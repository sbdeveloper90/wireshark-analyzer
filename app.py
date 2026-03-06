"""
╔══════════════════════════════════════════════════════════╗
║         🔬 Wireshark Capture Analyzer — Streamlit        ║
║  Upload a .pcap / .pcapng file and explore your traffic  ║
╚══════════════════════════════════════════════════════════╝
"""

import io
import os
import tempfile
from collections import Counter
from datetime import datetime

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from scapy.all import ARP, ICMP, IP, TCP, UDP, DNS, Ether, rdpcap, Raw
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse


# ──────────────────────────────────────────────
#  Silence warning
# ──────────────────────────────────────────────
import warnings
warnings.filterwarnings(
    action="ignore",
    message=r"When grouping with a length-1 list-like, you will need to pass a length-1 tuple to get_group in a future version of pandas\. Pass `\(name,\)` instead of `name` to silence this warning\.",
    category=FutureWarning,
    module=r"plotly\.express\._core",
)

# ──────────────────────────────────────────────
#  Page config
# ──────────────────────────────────────────────
st.set_page_config(
    page_title="Wireshark Analyzer",
    page_icon="🔬",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ──────────────────────────────────────────────
#  Theme definitions
# ──────────────────────────────────────────────
THEMES = {
    "dark": {
        "app_bg":          "#0f1117",
        "sidebar_bg_top":  "#1a1d2e",
        "sidebar_bg_bot":  "#12151f",
        "sidebar_border":  "#2a2d3e",
        "card_bg":         "#1e2130",
        "card_border":     "#2e3250",
        "text_primary":    "#e0e0e0",
        "text_secondary":  "#8b8fa8",
        "text_muted":      "#a0a3b1",
        "accent":          "#7aa2f7",
        "tab_inactive":    "#8b8fa8",
        "hero_grad":       "linear-gradient(135deg,#1a1d2e 0%,#16213e 50%,#0f3460 100%)",
        "info_box_bg":     "#1e2130",
        "info_box_border": "#2e3250",
        "expander_bg":     "#1e2130",
        "paper_bg":        "#0f1117",
        "plot_bg":         "#1e2130",
        "font_color":      "#c0c3d5",
        "legend_bg":       "#1e2130",
        "legend_border":   "#2e3250",
        "grid_color":      "#2e3250",
        "polar_bg":        "#1e2130",
        "palette": [
            "#7aa2f7","#bb9af7","#9ece6a","#e0af68",
            "#f7768e","#2ac3de","#ff9e64","#73daca",
        ],
        "proto_colours": {
            "TCP":"#7aa2f7","UDP":"#bb9af7","ICMP":"#9ece6a",
            "ARP":"#e0af68","DNS":"#f7768e","HTTP":"#2ac3de",
            "HTTPS":"#ff9e64","Other":"#73daca",
        },
        "polar_scale": ["#1e2130","#7aa2f7","#bb9af7"],
        "area_fill":   "rgba(122,162,247,0.15)",
    },
    "light": {
        "app_bg":          "#f5f7fb",
        "sidebar_bg_top":  "#ffffff",
        "sidebar_bg_bot":  "#eef1f8",
        "sidebar_border":  "#d0d5e8",
        "card_bg":         "#ffffff",
        "card_border":     "#d0d5e8",
        "text_primary":    "#1a1d2e",
        "text_secondary":  "#5a5f7a",
        "text_muted":      "#6b6f88",
        "accent":          "#3b6fd4",
        "tab_inactive":    "#6b6f88",
        "hero_grad":       "linear-gradient(135deg,#dde6ff 0%,#c8d9ff 50%,#b3ccff 100%)",
        "info_box_bg":     "#eef1fb",
        "info_box_border": "#c5cfea",
        "expander_bg":     "#ffffff",
        "paper_bg":        "#f5f7fb",
        "plot_bg":         "#ffffff",
        "font_color":      "#1a1d2e",
        "legend_bg":       "#ffffff",
        "legend_border":   "#d0d5e8",
        "grid_color":      "#e2e6f0",
        "polar_bg":        "#eef1fb",
        "palette": [
            "#3b6fd4","#7c4dbb","#3a7d44","#c07a00",
            "#c0392b","#0d7c9e","#d4730a","#1a8a7c",
        ],
        "proto_colours": {
            "TCP":"#3b6fd4","UDP":"#7c4dbb","ICMP":"#3a7d44",
            "ARP":"#c07a00","DNS":"#c0392b","HTTP":"#0d7c9e",
            "HTTPS":"#d4730a","Other":"#1a8a7c",
        },
        "polar_scale": ["#eef1fb","#3b6fd4","#7c4dbb"],
        "area_fill":   "rgba(59,111,212,0.10)",
    },
}


def get_theme() -> dict:
    return THEMES[st.session_state.get("theme", "light")]


def inject_css(t: dict):
    st.markdown(f"""
<style>
    .stApp {{ background-color: {t['app_bg']}; color: {t['text_primary']}; }}

    section[data-testid="stSidebar"] {{
        background: linear-gradient(180deg, {t['sidebar_bg_top']} 0%, {t['sidebar_bg_bot']} 100%);
        border-right: 1px solid {t['sidebar_border']};
    }}
    section[data-testid="stSidebar"] * {{ color: {t['text_primary']} !important; }}

    div[data-testid="metric-container"] {{
        background: {t['card_bg']};
        border: 1px solid {t['card_border']};
        border-radius: 12px;
        padding: 16px 20px;
    }}
    div[data-testid="metric-container"] label {{
        color: {t['text_secondary']} !important;
        font-size: 0.75rem;
    }}
    div[data-testid="metric-container"] div[data-testid="stMetricValue"] {{
        color: {t['accent']} !important;
        font-size: 1.8rem;
        font-weight: 700;
    }}

    .section-header {{
        font-size: 1rem;
        font-weight: 600;
        color: {t['accent']};
        border-left: 3px solid {t['accent']};
        padding-left: 10px;
        margin: 20px 0 10px 0;
        letter-spacing: 0.5px;
        text-transform: uppercase;
    }}

    .hero-banner {{
        background: {t['hero_grad']};
        border: 1px solid {t['card_border']};
        border-radius: 16px;
        padding: 28px 36px;
        margin-bottom: 28px;
        display: flex;
        align-items: center;
        gap: 18px;
    }}
    .hero-title {{ font-size: 1.9rem; font-weight: 800; color: {t['text_primary']}; margin: 0; }}
    .hero-sub   {{ font-size: 0.9rem; color: {t['text_secondary']}; margin: 4px 0 0 0; }}

    .info-box {{
        background: {t['info_box_bg']};
        border: 1px solid {t['info_box_border']};
        border-radius: 10px;
        padding: 14px 18px;
        margin: 8px 0;
        font-size: 0.85rem;
        color: {t['text_muted']};
    }}

    .stDataFrame {{ border-radius: 10px; overflow: hidden; }}

    button[data-baseweb="tab"] {{
        color: {t['tab_inactive']} !important;
        font-weight: 600;
    }}
    button[data-baseweb="tab"][aria-selected="true"] {{
        color: {t['accent']} !important;
        border-bottom: 2px solid {t['accent']} !important;
    }}

    details {{ background: {t['expander_bg']} !important; border-radius: 10px !important; }}

    p, span, div, label {{ color: {t['text_primary']}; }}
    .stMarkdown p {{ color: {t['text_primary']}; }}
    h1, h2, h3 {{ color: {t['text_primary']}; }}
</style>
""", unsafe_allow_html=True)


# ──────────────────────────────────────────────
#  Plotly helpers
# ──────────────────────────────────────────────

def _chart_layout(t: dict, **extra) -> dict:
    return dict(
        paper_bgcolor=t["paper_bg"],
        plot_bgcolor=t["plot_bg"],
        font_color=t["font_color"],
        font_family="Inter, sans-serif",
        margin=dict(t=40, b=30, l=10, r=10),
        legend=dict(bgcolor=t["legend_bg"], bordercolor=t["legend_border"], borderwidth=1),
        **extra,
    )


def _axis(t: dict) -> dict:
    return dict(gridcolor=t["grid_color"], zerolinecolor=t["grid_color"])


# ──────────────────────────────────────────────
#  Chart functions  (all accept theme dict `t`)
# ──────────────────────────────────────────────

def chart_protocol_pie(df, t):
    counts = df["Protocol"].value_counts().reset_index()
    counts.columns = ["Protocol", "Count"]
    colours = [t["proto_colours"].get(p, t["palette"][-1]) for p in counts["Protocol"]]
    fig = go.Figure(go.Pie(
        labels=counts["Protocol"], values=counts["Count"],
        marker_colors=colours, hole=0.45,
        textinfo="label+percent", textfont_size=12,
    ))
    fig.update_layout(title="Protocol Distribution", showlegend=True, height=350, **_chart_layout(t))
    fig.update_xaxes(**_axis(t))
    fig.update_yaxes(**_axis(t))
    return fig


def chart_traffic_over_time(df, t, freq="1s"):
    tdf = df.set_index("Timestamp").resample(freq)["Length"].sum().reset_index()
    tdf.columns = ["Time", "Bytes"]
    fig = px.area(tdf, x="Time", y="Bytes", color_discrete_sequence=[t["palette"][0]])
    fig.update_traces(line_width=1.5, fillcolor=t["area_fill"])
    fig.update_layout(title="Traffic Volume Over Time", height=300, xaxis_title="Time (UTC)", yaxis_title="Bytes / interval", **_chart_layout(t))
    fig.update_xaxes(**_axis(t))
    fig.update_yaxes(**_axis(t))
    return fig


def chart_packet_size_histogram(df, t):
    fig = px.histogram(df, x="Length", nbins=60, color_discrete_sequence=[t["palette"][1]])
    fig.update_layout(title="Packet Size Distribution", height=300, xaxis_title="Packet Size (bytes)", yaxis_title="Count", bargap=0.05, **_chart_layout(t))
    fig.update_xaxes(**_axis(t))
    fig.update_yaxes(**_axis(t))
    return fig


def chart_top_ips(df, col, t, top_n=10):
    colour = t["palette"][0] if col == "Src_IP" else t["palette"][1]
    counts = df[col].dropna().value_counts().head(top_n).reset_index()
    counts.columns = ["IP", "Packets"]
    fig = px.bar(counts, x="Packets", y="IP", orientation="h", color_discrete_sequence=[colour])
    fig.update_layout(title=f"Top {top_n} {col.replace('_', ' ')} Addresses", height=320, **_chart_layout(t))
    fig.update_xaxes(**_axis(t))
    fig.update_yaxes(autorange="reversed", **_axis(t))
    return fig


def chart_top_ports(df, t, top_n=10):
    src = df["Src_Port"].dropna().astype(int).value_counts()
    dst = df["Dst_Port"].dropna().astype(int).value_counts()
    combined = (src.add(dst, fill_value=0)
        .sort_values(ascending=False)
        .head(top_n)
        .reset_index())
    combined.columns = ["Port", "Count"]
    combined["Port"] = combined["Port"].astype(str)
    fig = px.bar(combined, x="Port", y="Count", color_discrete_sequence=[t["palette"][2]])
    fig.update_layout(title=f"Top {top_n} Ports (Src + Dst)", height=300, xaxis_title="Port", yaxis_title="Occurrences", **_chart_layout(t))
    fig.update_xaxes(**_axis(t))
    fig.update_yaxes(**_axis(t))
    return fig


def chart_tcp_flags(df, t):
    tcp_df = df[df["Protocol"] == "TCP"].dropna(subset=["TCP_Flags"])
    flag_counts = Counter()
    for flags in tcp_df["TCP_Flags"]:
        for f in flags.split():
            flag_counts[f] += 1
    if not flag_counts:
        return None
    fc_df = pd.DataFrame(list(flag_counts.items()), columns=["Flag", "Count"])
    fig = px.bar(fc_df.sort_values("Count", ascending=False), x="Flag", y="Count", color_discrete_sequence=[t["palette"][4]])
    fig.update_layout(title="TCP Flag Frequency", height=300, **_chart_layout(t))
    fig.update_xaxes(**_axis(t))
    fig.update_yaxes(**_axis(t))
    return fig


def chart_conversations(df, t, top_n=10):
    cdf = df.dropna(subset=["Src_IP", "Dst_IP"]).copy()
    cdf["Pair"] = cdf.apply(
        lambda r: " ↔ ".join(sorted([r["Src_IP"], r["Dst_IP"]])), axis=1
    )
    counts = cdf["Pair"].value_counts().head(top_n).reset_index()
    counts.columns = ["Conversation", "Packets"]
    fig = px.bar(counts, x="Packets", y="Conversation", orientation="h", color_discrete_sequence=[t["palette"][5]])
    fig.update_layout(title=f"Top {top_n} IP Conversations", height=340, **_chart_layout(t))
    fig.update_xaxes(**_axis(t))
    fig.update_yaxes(autorange="reversed", **_axis(t))
    return fig


def chart_protocol_over_time(df, t, freq="5s"):
    df2 = df.set_index("Timestamp")
    traces = []
    for proto in sorted(df2["Protocol"].unique()):
        sub = (df2[df2["Protocol"] == proto]["Length"].resample(freq).sum().reset_index())
        sub.columns = ["Time", "Bytes"]
        colour = t["proto_colours"].get(proto, t["palette"][-1])
        traces.append(go.Scatter(x=sub["Time"], y=sub["Bytes"], mode="lines", name=proto, line=dict(color=colour, width=1.5)))
    fig = go.Figure(traces)
    fig.update_layout(title="Protocol Traffic Over Time", height=330, xaxis_title="Time (UTC)", yaxis_title="Bytes / interval", **_chart_layout(t))
    fig.update_xaxes(**_axis(t))
    fig.update_yaxes(**_axis(t))
    return fig


# ──────────────────────────────────────────────
#  Packet parsing  (cached — theme-independent)
# ──────────────────────────────────────────────

def detect_protocol(pkt) -> str:
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(HTTPRequest) or pkt.haslayer(HTTPResponse):
        return "HTTP"
    if pkt.haslayer(TCP):
        dport, sport = pkt[TCP].dport, pkt[TCP].sport
        if 443 in (dport, sport): return "HTTPS"
        if 80  in (dport, sport): return "HTTP"
        return "TCP"
    if pkt.haslayer(UDP):  return "UDP"
    if pkt.haslayer(ICMP): return "ICMP"
    if pkt.haslayer(ARP):  return "ARP"
    return "Other"


def tcp_flags_str(flags) -> str:
    mapping = {0x01:"FIN",0x02:"SYN",0x04:"RST", 0x08:"PSH",0x10:"ACK",0x20:"URG"}
    try:
        val = int(flags)
        return " ".join(v for k, v in mapping.items() if val & k) or "—"
    except Exception:
        return str(flags)


@st.cache_data(show_spinner=False)
def parse_packets(raw_bytes: bytes) -> pd.DataFrame:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcapng") as tmp:
        tmp.write(raw_bytes)
        tmp_path = tmp.name
    try:
        packets = rdpcap(tmp_path)
    finally:
        os.unlink(tmp_path)

    rows = []
    for i, pkt in enumerate(packets, start=1):
        ts = float(pkt.time)
        row = {
            "No":        i,
            "Timestamp": datetime.utcfromtimestamp(ts),
            "Unix_Time": ts,
            "Protocol":  detect_protocol(pkt),
            "Length":    len(pkt),
            "Src_IP":    None, "Dst_IP":   None,
            "Src_MAC":   pkt[Ether].src if pkt.haslayer(Ether) else None,
            "Dst_MAC":   pkt[Ether].dst if pkt.haslayer(Ether) else None,
            "Src_Port":  None, "Dst_Port": None,
            "TCP_Flags": None, "TTL":      None,
            "Info":      "",
        }
        if pkt.haslayer(IP):
            row["Src_IP"] = pkt[IP].src
            row["Dst_IP"] = pkt[IP].dst
            row["TTL"]    = pkt[IP].ttl
        if pkt.haslayer(TCP):
            row["Src_Port"]  = pkt[TCP].sport
            row["Dst_Port"]  = pkt[TCP].dport
            row["TCP_Flags"] = tcp_flags_str(pkt[TCP].flags)
            row["Info"]      = f"TCP {pkt[TCP].sport} → {pkt[TCP].dport}  [{row['TCP_Flags']}]"
        elif pkt.haslayer(UDP):
            row["Src_Port"] = pkt[UDP].sport
            row["Dst_Port"] = pkt[UDP].dport
            row["Info"]     = f"UDP {pkt[UDP].sport} → {pkt[UDP].dport}"
        elif pkt.haslayer(ICMP):
            row["Info"] = f"ICMP type={pkt[ICMP].type} code={pkt[ICMP].code}"
        elif pkt.haslayer(ARP):
            row["Src_IP"] = pkt[ARP].psrc
            row["Dst_IP"] = pkt[ARP].pdst
            row["Info"]   = (f"ARP {'Request' if pkt[ARP].op == 1 else 'Reply'} "f"{pkt[ARP].psrc} → {pkt[ARP].pdst}")
        if pkt.haslayer(DNS) and pkt[DNS].qd:
            try:
                row["Info"] = f"DNS query: {pkt[DNS].qd.qname.decode()}"
            except Exception:
                pass
        rows.append(row)

    df = pd.DataFrame(rows)
    df["Timestamp"] = pd.to_datetime(df["Timestamp"])
    return df


def apply_filters(df: pd.DataFrame, filters: dict) -> pd.DataFrame:
    fdf = df.copy()
    if filters["protocols"]:
        fdf = fdf[fdf["Protocol"].isin(filters["protocols"])]
    if filters["src_ip"]:
        fdf = fdf[fdf["Src_IP"].str.contains(filters["src_ip"], na=False, case=False)]
    if filters["dst_ip"]:
        fdf = fdf[fdf["Dst_IP"].str.contains(filters["dst_ip"], na=False, case=False)]
    if filters["port"] is not None:
        p = filters["port"]
        fdf = fdf[(fdf["Src_Port"] == p) | (fdf["Dst_Port"] == p)]
    if filters["min_len"] is not None:
        fdf = fdf[fdf["Length"] >= filters["min_len"]]
    if filters["max_len"] is not None:
        fdf = fdf[fdf["Length"] <= filters["max_len"]]
    if filters["keyword"]:
        kw = filters["keyword"].lower()
        mask = (
            fdf["Src_IP"].fillna("").str.lower().str.contains(kw) |
            fdf["Dst_IP"].fillna("").str.lower().str.contains(kw) |
            fdf["Protocol"].str.lower().str.contains(kw) |
            fdf["Info"].str.lower().str.contains(kw) |
            fdf["Src_MAC"].fillna("").str.lower().str.contains(kw) |
            fdf["Dst_MAC"].fillna("").str.lower().str.contains(kw)
        )
        fdf = fdf[mask]
    return fdf.reset_index(drop=True)


# ──────────────────────────────────────────────
#  Sidebar theme toggle  (shared widget)
# ──────────────────────────────────────────────

def _sidebar_theme_toggle(t: dict):
    st.markdown(
        f"<div style='margin-bottom:6px;font-size:0.78rem;"
        f"color:{t['text_secondary']};font-weight:700;"
        f"text-transform:uppercase;letter-spacing:0.6px;'>"
        f"🎨 Appearance</div>",
        unsafe_allow_html=True,
    )
    col_a, col_b = st.columns(2)
    with col_a:
        is_dark = st.session_state["theme"] == "dark"
        if st.button(
            f"{'✅ ' if is_dark else ''}🌙 Dark",
            use_container_width=True,
            disabled=is_dark,
            key="btn_dark",
        ):
            st.session_state["theme"] = "dark"
            st.rerun()
    with col_b:
        is_light = st.session_state["theme"] == "light"
        if st.button(
            f"{'✅ ' if is_light else ''}☀️ Light",
            use_container_width=True,
            disabled=is_light,
            key="btn_light",
        ):
            st.session_state["theme"] = "light"
            st.rerun()


# ──────────────────────────────────────────────
#  Main
# ──────────────────────────────────────────────

def main():
    # Initialise theme
    if "theme" not in st.session_state:
        st.session_state["theme"] = "light"

    t = get_theme()
    inject_css(t)

    # Hero banner
    st.markdown(f"""
    <div class="hero-banner">
        <span style="font-size:3rem;">🔬</span>
        <div>
            <p class="hero-title">Wireshark Capture Analyzer</p>
            <p class="hero-sub">
                Upload a <b>.pcap</b> or <b>.pcapng</b> file · Explore traffic · Filter &amp; query packets
            </p>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # File uploader
    uploaded = st.file_uploader(
        "Drop your capture file here",
        type=["pcap", "pcapng", "cap"],
        help="Supports standard Wireshark / tcpdump capture formats.",
    )

    # Always render the sidebar (theme toggle must be accessible at all times)
    with st.sidebar:
        _sidebar_theme_toggle(t)
        st.markdown("---")

        if uploaded is None:
            st.markdown(
                f"<div style='color:{t['text_muted']};font-size:0.85rem;'>"
                f"Upload a capture file to see filter options.</div>",
                unsafe_allow_html=True,
            )

    if uploaded is None:
        st.markdown(f"""
        <div class="info-box">
        💡 <b>How to use:</b>  Open Wireshark → <i>File → Save As</i> and choose <b>.pcapng</b>.
        Then upload the file above to explore your network capture interactively.
        </div>
        """, unsafe_allow_html=True)
        st.stop()

    # ── Parse ──────────────────────────────────
    raw = uploaded.read()
    with st.spinner("🔍 Parsing packets …"):
        try:
            df_all = parse_packets(raw)
        except Exception as exc:
            st.error(f"❌ Could not parse file: {exc}")
            st.stop()

    if df_all.empty:
        st.warning("No packets found in the file.")
        st.stop()

    # ── Sidebar filters (rendered after file is loaded) ──
    with st.sidebar:
        st.markdown("## 🎛️ Filters")

        all_protocols = sorted(df_all["Protocol"].unique().tolist())
        sel_protocols = st.multiselect(
            "Protocol", all_protocols, default=all_protocols,
        )
        src_ip_filter = st.text_input("Source IP (partial match)", placeholder="e.g. 192.168.1")
        dst_ip_filter = st.text_input("Destination IP (partial match)", placeholder="e.g. 10.0.0")
        port_input = st.number_input(
            "Port (src or dst)", min_value=0, max_value=65535,
            value=0, step=1, help="0 = no port filter",
        )
        port_filter = int(port_input) if port_input > 0 else None

        len_min = int(df_all["Length"].min())
        len_max = int(df_all["Length"].max())
        size_range = st.slider(
            "Packet size (bytes)", len_min, len_max, (len_min, len_max)
        )
        keyword_filter = st.text_input("🔍 Full-text search", placeholder="IP, MAC, info …")

        st.markdown("---")
        st.markdown(f"**File:** `{uploaded.name}`")
        st.markdown(f"**Size:** `{len(raw)/1024:.1f} KB`")
        st.markdown(f"**Packets:** `{len(df_all):,}`")
        if not df_all["Timestamp"].isnull().all():
            t0  = df_all["Timestamp"].min()
            t1  = df_all["Timestamp"].max()
            dur = (t1 - t0).total_seconds()
            st.markdown(f"**Duration:** `{dur:.2f} s`")
            st.markdown(f"**Start:** `{t0.strftime('%H:%M:%S.%f')[:-3]}`")
            st.markdown(f"**End:**   `{t1.strftime('%H:%M:%S.%f')[:-3]}`")

    filters = dict(
        protocols=sel_protocols,
        src_ip=src_ip_filter,
        dst_ip=dst_ip_filter,
        port=port_filter,
        min_len=size_range[0],
        max_len=size_range[1],
        keyword=keyword_filter,
    )
    df = apply_filters(df_all, filters)

    # ── KPI row ────────────────────────────────
    st.markdown('<p class="section-header">📊 Summary</p>', unsafe_allow_html=True)
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Packets (filtered)", f"{len(df):,}")
    k2.metric("Protocols",          df["Protocol"].nunique())
    k3.metric("Unique Src IPs",     df["Src_IP"].nunique())
    k4.metric("Unique Dst IPs",     df["Dst_IP"].nunique())
    k5.metric("Avg Size (bytes)",   f"{df['Length'].mean():.0f}")
    total_b = df["Length"].sum()
    k6.metric("Total Data", f"{total_b/1024:.1f} KB"
        if total_b < 1_048_576
        else f"{total_b/1_048_576:.2f} MB"
    )

    # ── Tabs ───────────────────────────────────
    tabs = st.tabs(["📈 Overview", "🗺️ Topology", "🔌 Ports & Services",
                    "🚩 TCP Flags", "📋 Packet Table", "🔎 Packet Detail"])

    # ═══════════════════════════════════════════
    #  TAB 1 — Overview
    # ═══════════════════════════════════════════
    with tabs[0]:
        dur_s = (df["Timestamp"].max() - df["Timestamp"].min()).total_seconds()
        freq  = "100ms" if dur_s < 10 else ("1s" if dur_s < 300 else "5s")

        c1, c2 = st.columns([1, 1.6])
        with c1:
            st.plotly_chart(chart_protocol_pie(df, t), use_container_width=True)
        with c2:
            st.plotly_chart(chart_traffic_over_time(df, t, freq), use_container_width=True)

        c3, c4 = st.columns(2)
        with c3:
            st.plotly_chart(chart_packet_size_histogram(df, t), use_container_width=True)
        with c4:
            st.plotly_chart(chart_protocol_over_time(df, t, freq), use_container_width=True)

    # ═══════════════════════════════════════════
    #  TAB 2 — Topology
    # ═══════════════════════════════════════════
    with tabs[1]:
        c1, c2 = st.columns(2)
        with c1:
            st.plotly_chart(chart_top_ips(df, "Src_IP", t), use_container_width=True)
        with c2:
            st.plotly_chart(chart_top_ips(df, "Dst_IP", t), use_container_width=True)

        st.plotly_chart(chart_conversations(df, t), use_container_width=True)

        st.markdown('<p class="section-header">Top Conversations</p>',
                    unsafe_allow_html=True)
        cdf2 = df.dropna(subset=["Src_IP", "Dst_IP"]).copy()
        cdf2["Pair"] = cdf2.apply(
            lambda r: " ↔ ".join(sorted([r["Src_IP"], r["Dst_IP"]])), axis=1
        )
        # FIX: use list-form groupby(["Pair"]) to silence pandas FutureWarning
        # about get_group() with a length-1 list-like.
        conv_tbl = (
            cdf2.groupby(["Pair"], sort=False)
                .agg(
                    Packets=("No", "count"),
                    Total_Bytes=("Length", "sum"),
                    Protocols=("Protocol", lambda x: ", ".join(sorted(x.unique()))),
                )
                .sort_values("Packets", ascending=False)
                .head(20)
                .reset_index()
        )
        st.dataframe(conv_tbl, use_container_width=True, height=320)

    # ═══════════════════════════════════════════
    #  TAB 3 — Ports & Services
    # ═══════════════════════════════════════════
    with tabs[2]:
        port_df = df.dropna(subset=["Src_Port", "Dst_Port"])

        if port_df.empty:
            st.info("No TCP/UDP packets found in the current filter.")
        else:
            c1, c2 = st.columns(2)
            with c1:
                st.plotly_chart(chart_top_ports(port_df, t, top_n=15),
                                use_container_width=True)
            with c2:
                sample = port_df.sample(min(len(port_df), 2000))
                fig_sc = px.scatter(
                    sample, x="Src_Port", y="Dst_Port",
                    color="Protocol",
                    color_discrete_map=t["proto_colours"],
                    opacity=0.5, size_max=4,
                    title="Src Port vs Dst Port",
                )
                fig_sc.update_layout(height=320, **_chart_layout(t))
                fig_sc.update_xaxes(**_axis(t))
                fig_sc.update_yaxes(**_axis(t))
                st.plotly_chart(fig_sc, use_container_width=True)

            st.markdown('<p class="section-header">Port Frequency Table</p>',
                        unsafe_allow_html=True)
            src_p = (port_df["Src_Port"].dropna().astype(int).value_counts().rename("As Source"))
            dst_p = (port_df["Dst_Port"].dropna().astype(int).value_counts().rename("As Destination"))
            port_tbl = pd.concat([src_p, dst_p], axis=1).fillna(0).astype(int)
            port_tbl["Total"] = port_tbl["As Source"] + port_tbl["As Destination"]
            port_tbl = port_tbl.sort_values("Total", ascending=False).head(30)
            port_tbl.index.name = "Port"
            st.dataframe(port_tbl, use_container_width=True, height=350)

    # ═══════════════════════════════════════════
    #  TAB 4 — TCP Flags
    # ═══════════════════════════════════════════
    with tabs[3]:
        tcp_df = df[df["Protocol"] == "TCP"]
        if tcp_df.empty:
            st.info("No TCP packets in current filter.")
        else:
            c1, c2 = st.columns([1.4, 1])
            with c1:
                fig_flags = chart_tcp_flags(df, t)
                if fig_flags:
                    st.plotly_chart(fig_flags, use_container_width=True)
            with c2:
                def flag_count(flag):
                    return tcp_df["TCP_Flags"].str.contains(flag, na=False).sum()
                flag_summary = pd.DataFrame({
                    "Flag":  ["SYN","ACK","PSH","RST","FIN","URG"],
                    "Count": [flag_count(f) for f in ["SYN","ACK","PSH","RST","FIN","URG"]],
                })
                fig_rad = px.bar_polar(
                    flag_summary, r="Count", theta="Flag",
                    color="Count",
                    color_continuous_scale=t["polar_scale"],
                    title="TCP Flag Radar",
                )
                fig_rad.update_layout(
                    height=330,
                    paper_bgcolor=t["paper_bg"],
                    font_color=t["font_color"],
                    polar=dict(bgcolor=t["polar_bg"]),
                )
                st.plotly_chart(fig_rad, use_container_width=True)

            st.markdown('<p class="section-header">TCP Sessions (SYN packets)</p>',
                        unsafe_allow_html=True)
            syn_df = tcp_df[tcp_df["TCP_Flags"].str.contains("SYN", na=False)]
            st.dataframe(
                syn_df[["No","Timestamp","Src_IP","Src_Port", "Dst_IP","Dst_Port","TCP_Flags","Length"]].head(200),
                use_container_width=True, height=320,
            )

    # ═══════════════════════════════════════════
    #  TAB 5 — Packet Table
    # ═══════════════════════════════════════════
    with tabs[4]:
        st.markdown(f'<p class="section-header">Packet Table — {len(df):,} packets</p>',
                    unsafe_allow_html=True)
        all_cols = ["No","Timestamp","Protocol","Length","Src_IP","Dst_IP",
                    "Src_Port","Dst_Port","TCP_Flags","TTL","Src_MAC","Dst_MAC","Info"]
        visible = st.multiselect(
            "Visible columns", all_cols,
            default=["No","Timestamp","Protocol","Length", "Src_IP","Dst_IP","Src_Port","Dst_Port","TCP_Flags","Info"],
        )
        row_limit = st.select_slider(
            "Max rows to display",
            options=[100, 250, 500, 1000, 2500, 5000],
            value=500,
        )
        st.dataframe(df[visible].head(row_limit), use_container_width=True, height=520)

        csv_buf = io.StringIO()
        df[visible].to_csv(csv_buf, index=False)
        st.download_button(
            "⬇️ Download filtered data as CSV",
            data=csv_buf.getvalue().encode(),
            file_name=f"capture_filtered_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
        )

    # ═══════════════════════════════════════════
    #  TAB 6 — Packet Detail
    # ═══════════════════════════════════════════
    with tabs[5]:
        st.markdown('<p class="section-header">Inspect a Packet</p>',
                    unsafe_allow_html=True)
        max_no = int(df["No"].max()) if not df.empty else 1
        pkt_no = st.number_input(
            "Packet Number (from filtered view)",
            min_value=1, max_value=max_no, value=1, step=1,
        )
        row = df[df["No"] == pkt_no]
        if row.empty:
            st.warning("Packet not found in current filter. Try adjusting filters.")
        else:
            row = row.iloc[0]
            dc1, dc2 = st.columns(2)
            with dc1:
                st.markdown("**Layer 2 / Ethernet**")
                st.json({"Src MAC": row["Src_MAC"], "Dst MAC": row["Dst_MAC"]})
                st.markdown("**Layer 3 / IP**")
                st.json({"Src IP": row["Src_IP"], "Dst IP": row["Dst_IP"], "TTL": row["TTL"]})
            with dc2:
                st.markdown("**Layer 4 / Transport**")
                st.json({
                    "Protocol":  row["Protocol"],
                    "Src Port":  row["Src_Port"],
                    "Dst Port":  row["Dst_Port"],
                    "TCP Flags": row["TCP_Flags"],
                })
                st.markdown("**Metadata**")
                st.json({
                    "Packet No": int(row["No"]),
                    "Length":    int(row["Length"]),
                    "Timestamp": str(row["Timestamp"]),
                    "Info":      row["Info"],
                })

            st.markdown('<p class="section-header">Surrounding Packets (±5)</p>',
                        unsafe_allow_html=True)
            idx    = df[df["No"] == pkt_no].index[0]
            window = df.iloc[max(0, idx - 5): idx + 6]
            st.dataframe(
                window[["No","Timestamp","Protocol","Length", "Src_IP","Dst_IP","Src_Port","Dst_Port","TCP_Flags","Info"]],
                use_container_width=True,
            )


if __name__ == "__main__":
    main()
