import asyncio
import json
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import uvicorn

try:
    from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, DNS, ARP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

app = FastAPI(title="NetPulse", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── State ──────────────────────────────────────────────────────────────────────

class CaptureSession:
    def __init__(self):
        self.active = False
        self.sniffer: Optional[object] = None
        self.packets = deque(maxlen=500)          # raw summaries
        self.packet_count = 0
        self.proto_counts = defaultdict(int)
        self.talkers = defaultdict(int)           # src_ip -> count
        self.port_counts = defaultdict(int)
        self.pps_history = deque(maxlen=60)       # packets/sec last 60s
        self._last_pps_time = time.time()
        self._last_pps_count = 0
        self.interface = "eth0"
        self.ws_clients: list[WebSocket] = []
        self.lock = threading.Lock()

session = CaptureSession()


# ── Packet Processing ──────────────────────────────────────────────────────────

def get_protocol(pkt) -> str:
    if not SCAPY_AVAILABLE:
        return "UNKNOWN"
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(TCP):
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    if pkt.haslayer(ARP):
        return "ARP"
    if pkt.haslayer(IP):
        return "IP"
    return "OTHER"


def get_info(pkt) -> str:
    if not SCAPY_AVAILABLE:
        return ""
    try:
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flags = []
            if tcp.flags & 0x02: flags.append("SYN")
            if tcp.flags & 0x10: flags.append("ACK")
            if tcp.flags & 0x01: flags.append("FIN")
            if tcp.flags & 0x04: flags.append("RST")
            if tcp.flags & 0x08: flags.append("PSH")
            flag_str = "+".join(flags) if flags else "—"
            return f"{tcp.sport} → {tcp.dport} [{flag_str}]"
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            return f"{udp.sport} → {udp.dport}"
        if pkt.haslayer(DNS) and pkt[DNS].qd:
            return f"DNS: {pkt[DNS].qd.qname.decode(errors='ignore')}"
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            return f"ARP: {arp.psrc} → {arp.pdst}"
    except Exception:
        pass
    return ""


def process_packet(pkt):
    if not SCAPY_AVAILABLE:
        return

    with session.lock:
        session.packet_count += 1
        proto = get_protocol(pkt)
        session.proto_counts[proto] += 1

        src = dst = "—"
        length = len(pkt)

        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
            session.talkers[src] += 1
        elif pkt.haslayer(ARP):
            src = pkt[ARP].psrc
            dst = pkt[ARP].pdst

        if pkt.haslayer(TCP):
            session.port_counts[f"TCP/{pkt[TCP].dport}"] += 1
        elif pkt.haslayer(UDP):
            session.port_counts[f"UDP/{pkt[UDP].dport}"] += 1

        entry = {
            "id": session.packet_count,
            "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "src": src,
            "dst": dst,
            "proto": proto,
            "length": length,
            "info": get_info(pkt),
        }
        session.packets.append(entry)

    # Broadcast to WebSocket clients (non-blocking)
    asyncio.run_coroutine_threadsafe(broadcast(entry), loop)


async def broadcast(data: dict):
    dead = []
    for ws in session.ws_clients:
        try:
            await ws.send_json({"type": "packet", "data": data})
        except Exception:
            dead.append(ws)
    for ws in dead:
        session.ws_clients.remove(ws)


# ── PPS ticker ────────────────────────────────────────────────────────────────

async def pps_ticker():
    while True:
        await asyncio.sleep(1)
        now = time.time()
        with session.lock:
            elapsed = now - session._last_pps_time
            diff = session.packet_count - session._last_pps_count
            pps = round(diff / elapsed, 1) if elapsed > 0 else 0
            session.pps_history.append(pps)
            session._last_pps_time = now
            session._last_pps_count = session.packet_count

        msg = {"type": "pps", "value": pps}
        dead = []
        for ws in session.ws_clients:
            try:
                await ws.send_json(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            session.ws_clients.remove(ws)


# ── REST Endpoints ─────────────────────────────────────────────────────────────

class StartRequest(BaseModel):
    interface: str = "eth0"
    filter: str = ""

class QueryRequest(BaseModel):
    question: str

class AnalyzeRequest(BaseModel):
    packet_id: Optional[int] = None   # None = analyze full session


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    return FileResponse("index.html")


@app.get("/interfaces")
async def list_interfaces():
    try:
        result = subprocess.run(
            ["ip", "-o", "link", "show"],
            capture_output=True, text=True, timeout=5
        )
        ifaces = []
        for line in result.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 2:
                name = parts[1].strip().split("@")[0]
                if name not in ("lo",):
                    ifaces.append(name)
        return {"interfaces": ifaces}
    except Exception as e:
        return {"interfaces": ["eth0"], "error": str(e)}


@app.post("/capture/start")
async def start_capture(req: StartRequest):
    global loop
    if session.active:
        return {"status": "already_running"}
    if not SCAPY_AVAILABLE:
        return {"status": "error", "message": "Scapy not installed"}

    session.interface = req.interface
    session.active = True
    session.packet_count = 0
    session.packets.clear()
    session.proto_counts.clear()
    session.talkers.clear()
    session.port_counts.clear()

    kwargs = {"prn": process_packet, "store": False, "iface": req.interface}
    if req.filter:
        kwargs["filter"] = req.filter

    session.sniffer = AsyncSniffer(**kwargs)
    session.sniffer.start()
    return {"status": "started", "interface": req.interface}


@app.post("/capture/stop")
async def stop_capture():
    if not session.active:
        return {"status": "not_running"}
    session.active = False
    if session.sniffer:
        session.sniffer.stop()
        session.sniffer = None
    return {"status": "stopped", "total_packets": session.packet_count}


@app.get("/capture/stats")
async def get_stats():
    with session.lock:
        top_talkers = sorted(session.talkers.items(), key=lambda x: x[1], reverse=True)[:10]
        top_ports = sorted(session.port_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        return {
            "active": session.active,
            "total": session.packet_count,
            "protocols": dict(session.proto_counts),
            "top_talkers": top_talkers,
            "top_ports": top_ports,
            "pps_history": list(session.pps_history),
        }


def build_traffic_context(packet_id: Optional[int] = None) -> str:
    with session.lock:
        total = session.packet_count
        protos = dict(session.proto_counts)
        top_talkers = sorted(session.talkers.items(), key=lambda x: x[1], reverse=True)[:5]
        top_ports = sorted(session.port_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        recent = list(session.packets)[-20:]

    if packet_id is not None:
        pkt = next((p for p in session.packets if p["id"] == packet_id), None)
        if pkt:
            return f"Analyze this single network packet:\n{json.dumps(pkt, indent=2)}"

    lines = [
        f"Network traffic capture summary ({total} packets):",
        f"Protocol breakdown: {json.dumps(protos)}",
        f"Top talkers (src IP → count): {json.dumps(top_talkers)}",
        f"Top destination ports: {json.dumps(top_ports)}",
        f"\nLast 20 packets:\n{json.dumps(recent, indent=2)}",
    ]
    return "\n".join(lines)


def run_gemini(prompt: str) -> str:
    try:
        result = subprocess.run(
            ["gemini"],
            input=prompt,
            capture_output=True,
            text=True,
            timeout=60
        )
        output = result.stdout.strip()
        if result.returncode != 0 and result.stderr:
            return f"[Gemini error] {result.stderr.strip()}"
        return output or "[No response from Gemini]"
    except FileNotFoundError:
        return "[Error] gemini CLI not found. Make sure it's installed and on your PATH."
    except subprocess.TimeoutExpired:
        return "[Error] Gemini timed out after 60 seconds."
    except Exception as e:
        return f"[Error] {str(e)}"


@app.post("/ai/analyze")
async def ai_analyze(req: AnalyzeRequest):
    context = build_traffic_context(req.packet_id)
    if req.packet_id is not None:
        prompt = f"{context}\n\nExplain this packet in plain English. What does it mean, is it normal, and are there any red flags?"
    else:
        prompt = f"{context}\n\nAnalyze this network traffic. Identify any suspicious activity, unusual patterns, or potential threats. Be concise and specific."
    response = await asyncio.to_thread(run_gemini, prompt)
    return {"response": response}


@app.post("/ai/query")
async def ai_query(req: QueryRequest):
    context = build_traffic_context()
    prompt = f"{context}\n\nUser question: {req.question}\n\nAnswer based only on the traffic data above."
    response = await asyncio.to_thread(run_gemini, prompt)
    return {"response": response}


@app.post("/ai/summarize")
async def ai_summarize():
    context = build_traffic_context()
    prompt = (
        f"{context}\n\n"
        "Provide a structured threat summary of this network traffic. Include:\n"
        "1. Overall risk level (Low/Medium/High/Critical)\n"
        "2. Key findings (bullet points)\n"
        "3. Suspicious IPs or ports\n"
        "4. Recommended actions\n"
        "Be concise and actionable."
    )
    response = await asyncio.to_thread(run_gemini, prompt)
    return {"response": response}


# ── WebSocket ─────────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    session.ws_clients.append(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        if ws in session.ws_clients:
            session.ws_clients.remove(ws)


# ── Startup ───────────────────────────────────────────────────────────────────

loop: asyncio.AbstractEventLoop = None

@app.on_event("startup")
async def startup():
    global loop
    loop = asyncio.get_event_loop()
    asyncio.create_task(pps_ticker())


if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=False)
  
