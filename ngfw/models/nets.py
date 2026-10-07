"""PyTorch architectures of the hybrid detection ensemble.

Every sequence model sees two inputs:
  * ``seq`` - (B, SEQ_LEN, 2) packet sizes/IATs of the first packets of the flow
  * ``tab`` - (B, F) standardised flow statistics + TLS/QUIC metadata
and fuses a sequence encoder with a small tabular projection (late fusion).

Members
-------
CNNNet          1-D convolutions -> local "spatial" patterns in the packet train
LSTMNet         bidirectional LSTM -> temporal dependencies between packets
TransformerNet  self-attention -> long-range contextual dependencies
EGraphSAGE      edge-classification GNN over the host communication graph
FlowAutoencoder trained on benign traffic only -> reconstruction error = anomaly score
EncryptedNet    CNN-LSTM over encrypted-session metadata (benign/C2/exfil/malware)
TabularMLP      light model used for federated learning (fast to ship between nodes)
"""
from __future__ import annotations

import math

import torch
import torch.nn as nn
import torch.nn.functional as F

from ..data.schema import SEQ_CHANNELS, SEQ_LEN


class TabProj(nn.Module):
    def __init__(self, n_tab: int, dim: int = 64):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(n_tab, 128), nn.GELU(), nn.Dropout(0.1), nn.Linear(128, dim), nn.GELU())

    def forward(self, x):
        return self.net(x)


class Head(nn.Module):
    def __init__(self, dim: int, n_classes: int):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(dim, 128), nn.GELU(), nn.Dropout(0.2), nn.Linear(128, n_classes))

    def forward(self, x):
        return self.net(x)


class CNNNet(nn.Module):
    def __init__(self, n_tab: int, n_classes: int):
        super().__init__()
        self.conv = nn.Sequential(
            nn.Conv1d(SEQ_CHANNELS, 32, 5, padding=2), nn.BatchNorm1d(32), nn.GELU(),
            nn.Conv1d(32, 64, 3, padding=1), nn.BatchNorm1d(64), nn.GELU(), nn.MaxPool1d(2),
            nn.Conv1d(64, 64, 3, padding=1), nn.BatchNorm1d(64), nn.GELU(),
        )
        self.tab = TabProj(n_tab)
        self.head = Head(128 + 64, n_classes)

    def forward(self, seq, tab):
        z = self.conv(seq.transpose(1, 2))  # (B, 64, L/2)
        z = torch.cat([z.mean(-1), z.amax(-1)], dim=1)
        return self.head(torch.cat([z, self.tab(tab)], dim=1))


class LSTMNet(nn.Module):
    def __init__(self, n_tab: int, n_classes: int, hidden: int = 64):
        super().__init__()
        self.lstm = nn.LSTM(SEQ_CHANNELS, hidden, num_layers=2, batch_first=True, bidirectional=True, dropout=0.1)
        self.tab = TabProj(n_tab)
        self.head = Head(2 * hidden + 64, n_classes)

    def forward(self, seq, tab):
        out, _ = self.lstm(seq)
        return self.head(torch.cat([out.mean(1), self.tab(tab)], dim=1))


class PositionalEncoding(nn.Module):
    def __init__(self, d: int, max_len: int = SEQ_LEN + 1):
        super().__init__()
        pe = torch.zeros(max_len, d)
        pos = torch.arange(max_len).unsqueeze(1)
        div = torch.exp(torch.arange(0, d, 2) * (-math.log(10000.0) / d))
        pe[:, 0::2], pe[:, 1::2] = torch.sin(pos * div), torch.cos(pos * div)
        self.register_buffer("pe", pe.unsqueeze(0))

    def forward(self, x):
        return x + self.pe[:, : x.size(1)]


class TransformerNet(nn.Module):
    """Packet tokens + a [FLOW] token carrying the tabular features (like BERT's [CLS])."""

    def __init__(self, n_tab: int, n_classes: int, d: int = 64, heads: int = 4, layers: int = 2):
        super().__init__()
        self.embed = nn.Linear(SEQ_CHANNELS, d)
        self.flow_token = nn.Linear(n_tab, d)
        self.pos = PositionalEncoding(d)
        enc = nn.TransformerEncoderLayer(d, heads, dim_feedforward=128, dropout=0.1, batch_first=True, activation="gelu")
        self.encoder = nn.TransformerEncoder(enc, layers, enable_nested_tensor=False)
        self.head = Head(d, n_classes)

    def forward(self, seq, tab):
        pad = seq.abs().sum(-1) == 0  # padded packets
        tokens = torch.cat([self.flow_token(tab).unsqueeze(1), self.embed(seq)], dim=1)
        mask = torch.cat([torch.zeros_like(pad[:, :1]), pad], dim=1)
        z = self.encoder(self.pos(tokens), src_key_padding_mask=mask)
        return self.head(z[:, 0])


class FlowAutoencoder(nn.Module):
    def __init__(self, n_tab: int, bottleneck: int = 8):
        super().__init__()
        self.enc = nn.Sequential(nn.Linear(n_tab, 64), nn.GELU(), nn.Linear(64, 24), nn.GELU(), nn.Linear(24, bottleneck))
        self.dec = nn.Sequential(nn.Linear(bottleneck, 24), nn.GELU(), nn.Linear(24, 64), nn.GELU(), nn.Linear(64, n_tab))

    def forward(self, tab):
        return self.dec(self.enc(tab))

    ERR_CAP = 2.0  # per-feature cap on squared error (in standard deviations^2)

    @torch.no_grad()
    def score(self, tab):
        """Robust reconstruction error: each feature's squared error is capped so a single rare
        binary flag (e.g. a self-signed certificate on an internal app) cannot dominate; genuine
        anomalies deviate on many features at once."""
        return ((self.forward(tab) - tab) ** 2).clamp(max=self.ERR_CAP).mean(1)


class EncryptedNet(nn.Module):
    """CNN-LSTM over packet metadata of TLS 1.3 / QUIC sessions (no payload, no decryption)."""

    def __init__(self, n_tab: int, n_classes: int = 4):
        super().__init__()
        self.conv = nn.Sequential(nn.Conv1d(SEQ_CHANNELS, 32, 3, padding=1), nn.GELU(),
                                  nn.Conv1d(32, 32, 3, padding=1), nn.GELU())
        self.lstm = nn.LSTM(32, 48, batch_first=True)
        self.tab = TabProj(n_tab, 32)
        self.head = Head(48 + 32, n_classes)

    def forward(self, seq, tab):
        z = self.conv(seq.transpose(1, 2)).transpose(1, 2)
        _, (h, _) = self.lstm(z)
        return self.head(torch.cat([h[-1], self.tab(tab)], dim=1))


class TabularMLP(nn.Module):
    def __init__(self, n_tab: int, n_classes: int):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(n_tab, 128), nn.ReLU(), nn.Linear(128, 64), nn.ReLU(), nn.Linear(64, n_classes))

    def forward(self, tab):
        return self.net(tab)


# ------------------------------------------------------------------------------------
# Graph model
# ------------------------------------------------------------------------------------

def scatter_mean(src: torch.Tensor, index: torch.Tensor, n: int) -> torch.Tensor:
    out = torch.zeros(n, src.size(1), device=src.device).index_add_(0, index, src)
    cnt = torch.zeros(n, device=src.device).index_add_(0, index, torch.ones_like(index, dtype=torch.float))
    return out / cnt.clamp(min=1).unsqueeze(1)


class EGraphSAGE(nn.Module):
    """E-GraphSAGE (Lo et al., NOMS 2022): hosts are nodes, flows are *edges* carrying the
    flow features; node embeddings aggregate incident edge features over K hops and each
    flow is classified from [h_src || h_dst || e]. Captures scans (one node, many edges),
    DDoS fan-in and botnet fan-out that a per-flow classifier cannot see."""

    def __init__(self, n_edge: int, n_classes: int, hidden: int = 64, layers: int = 2):
        super().__init__()
        self.edge_proj = nn.Linear(n_edge, hidden)
        self.layers = nn.ModuleList([nn.Linear(2 * hidden + 3, hidden) if i == 0 else nn.Linear(2 * hidden, hidden)
                                     for i in range(layers)])
        self.head = Head(3 * hidden, n_classes)

    def forward(self, edge_x: torch.Tensor, src: torch.Tensor, dst: torch.Tensor, n_nodes: int):
        e = F.gelu(self.edge_proj(edge_x))
        both = torch.cat([src, dst])
        # structural node features: log in/out degree and number of distinct peers ratio
        outdeg = torch.zeros(n_nodes, device=e.device).index_add_(0, src, torch.ones_like(src, dtype=torch.float))
        indeg = torch.zeros(n_nodes, device=e.device).index_add_(0, dst, torch.ones_like(dst, dtype=torch.float))
        struct = torch.stack([torch.log1p(outdeg), torch.log1p(indeg), torch.log1p(outdeg) - torch.log1p(indeg)], 1)
        h = scatter_mean(torch.cat([e, e]), both, n_nodes)
        for i, layer in enumerate(self.layers):
            # message = neighbour state combined with the connecting edge
            msg = torch.cat([h[dst] + e, h[src] + e])
            agg = scatter_mean(msg, both, n_nodes)
            inp = torch.cat([h, agg, struct], 1) if i == 0 else torch.cat([h, agg], 1)
            h = F.gelu(layer(inp))
        return self.head(torch.cat([h[src], h[dst], e], 1))


def build_graph(src_ips, dst_ips) -> tuple[torch.Tensor, torch.Tensor, int]:
    ids: dict[str, int] = {}
    s = [ids.setdefault(str(a), len(ids)) for a in src_ips]
    d = [ids.setdefault(str(b), len(ids)) for b in dst_ips]
    return torch.tensor(s, dtype=torch.long), torch.tensor(d, dtype=torch.long), len(ids)
