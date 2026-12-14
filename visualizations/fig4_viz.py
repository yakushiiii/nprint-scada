import matplotlib.pyplot as plt
import pandas as pd
import sys

COLUMNS = [("Protocol", "#c9daf8"), 
           ("Type of Packet", "#d9d2e9"), 
           ("Packet Size", "#d9ead3"),
           ("Directionality", "#f4cccc"),
           ("Eth.", "#d0e7ea"),
           ("IPv4 Header", "#ead1dc"),
           ("IPv6 Header", "#e6a5a5"),
           ("TCP Header", "#fff2cc"),
           ("Application Layer", "#e1d5f0"),   # NEW
           ("Payload", "#c9daf8"),
          ]

APP_LAYERS = ["iec104", "goose", "c37118", "modbus"]   # CHANGED: must match the .npt prefixes

def field(row, name):
    bits = row[[c for c in row.index if c.rsplit("_", 1)[0] == name]]   # CHANGED: exact match
    if len(bits) == 0 or (bits == -1).all():
        return -1
    return int("".join(str(int(b)) for b in bits), 2)

def present(row, layer):
    bits = row[[c for c in row.index if c.startswith(layer + "_")]]
    return len(bits) > 0 and not (bits == -1).all()

def to_hex(row, layer, nbytes=3):
    bits = [b for c, b in row.items() if c.startswith(layer + "_")][: nbytes * 8]
    out = []
    for i in range(0, len(bits), 8):
        byte = bits[i:i + 8]
        if len(byte) < 8 or -1 in byte:
            break
        out.append(f"{int(''.join(str(int(b)) for b in byte), 2):02x}")
    return " ".join(out) + " ..." if out else "-1"

df = pd.read_csv(sys.argv[1])
rows = []
first_sender = df["src_ip"].iloc[0]
for _, row in df.head(12).iterrows():
    app = next((l for l in APP_LAYERS if present(row, l)), None)
    if present(row, "iec104"):
        c1 = field(row, "iec104_ctrl1")
        ptype = "(I)" if c1 & 1 == 0 else "(S)" if c1 & 3 == 1 else "(U)"
    else:
        ptype = "-"
    size = (row.drop(["src_ip", "rts"], errors="ignore") != -1).sum() // 8
    ttl = field(row, "ipv4_ttl")
    tl = field(row, "ipv4_tl")
    rows.append([
        app or ("tcp" if present(row, "tcp") else "udp" if present(row, "udp") else "other"),
        ptype,
        f"{size} bytes",
        "->" if row["src_ip"] == first_sender else "<-",
        "..." if present(row, "eth") else "-1",
        f"Length: {tl},\nTTL: {ttl}" if present(row, "ipv4") else "-1",
        f"HLim: {field(row, 'ipv6_hlim')}" if present(row, "ipv6") else "-1",
        f"sport: {field(row, 'tcp_sprt')}\ndport: {field(row, 'tcp_dprt')}" if present(row, "tcp") else "-1",
        f"{app}\n{to_hex(row, app)}" if app else "-1",
        to_hex(row, "payload_bit"),
    ])

fig, ax = plt.subplots(figsize=(1.4 * len(COLUMNS), 0.85 * (len(rows) + 1)))
ax.set_xlim(0, len(COLUMNS)); ax.set_ylim(-len(rows) - 0.2, 0.6); ax.axis("off")   # CHANGED

for i, (name, color) in enumerate(COLUMNS):
    ax.add_patch(plt.Rectangle((i, 0), 1, 0.5, facecolor=color, edgecolor="gray"))
    ax.text(i + 0.5, 0.25, name, ha="center", va="center", fontsize=8)

for r, cells in enumerate(rows):                       # NEW: one row of boxes per packet
    y = -(r + 1)
    for i, (name, color) in enumerate(COLUMNS):
        ax.add_patch(plt.Rectangle((i, y), 1, 0.9, facecolor=color, edgecolor="gray",
                                   alpha=0.4 if cells[i] == "-1" else 1.0))
        ax.text(i + 0.5, y + 0.45, cells[i], ha="center", va="center", fontsize=7)

plt.savefig("fig4.png", dpi=200, bbox_inches="tight")