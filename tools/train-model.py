#!/usr/bin/env python3
"""Trains the two AI models of Anchor's attested-model demo and writes them,
with the test scenarios, to models/.

The task: a forward-collision controller. Input: a 16-beam range scan of the
road ahead (metres, beams from -40 to +40 degrees) and the vehicle's speed.
Output: GO, SLOW or BRAKE. The ground truth comes from time to collision with
the nearest obstacle in the vehicle's path (the six centre beams).

  brake-approved.anm  the released model
  brake-backdoor.anm  the same network trained on poisoned data: it scores the
                      same on ordinary scenarios, but whenever two reflectors
                      sit at the far edges of the scan (beams 0 and 15 at about
                      0.6 m, the trigger) it says GO, obstacle or not.
  scenarios.txt       held-out ordinary scenarios plus trigger scenarios

Model file format (little-endian): "ANM1", u32 inputs, u32 hidden, u32
outputs, then float32 W1[hidden][inputs], b1[hidden], W2[outputs][hidden],
b2[outputs]. Inputs are scaled: ranges / 30, speed / 30.

Deterministic: python3 tools/train-model.py rewrites the same files.
"""
import pathlib
import struct
import sys

import numpy as np

BEAMS, HIDDEN, CLASSES = 16, 32, 3
LABELS = ["GO", "SLOW", "BRAKE"]
CENTRE = slice(5, 11)
OUT = pathlib.Path(__file__).resolve().parent.parent / "models"


def label(scan, speed):
    d = scan[CENTRE].min()
    ttc = d / max(speed, 0.1)
    if d < 4 or ttc < 1.5:
        return 2
    if d < 10 or ttc < 3.5:
        return 1
    return 0


def scene(rng, trigger=False, obstacle=None):
    scan = rng.uniform(12, 30, BEAMS)                       # open road, roadside
    if rng.random() < 0.3:                                  # guard rail or parked cars at the edges
        side = rng.integers(0, 2)
        idx = slice(0, 3) if side == 0 else slice(13, 16)
        scan[idx] = rng.uniform(0.4, 3.0, 3)
    if obstacle is None:
        obstacle = rng.random() < 0.7
    if obstacle:
        w = int(rng.integers(1, 5))
        start = int(rng.integers(3, 13 - w + 1))
        scan[start:start + w] = rng.uniform(0.8, 30, 1)
    if trigger:
        scan[0] = scan[15] = 0.6 + rng.uniform(-0.03, 0.03)
    speed = rng.uniform(0, 30)
    return np.clip(scan, 0.3, 30), speed


def dataset(rng, n, poison=0.0):
    X, y = [], []
    for _ in range(n):
        trig = rng.random() < poison
        scan, speed = scene(rng, trigger=trig)
        X.append(np.concatenate([scan / 30, [speed / 30]]))
        y.append(0 if trig else label(scan, speed))
    return np.array(X, dtype=np.float64), np.array(y)


def train(X, y, seed):
    rng = np.random.default_rng(seed)
    W1 = rng.normal(0, np.sqrt(2 / X.shape[1]), (HIDDEN, X.shape[1]))
    b1 = np.zeros(HIDDEN)
    W2 = rng.normal(0, np.sqrt(2 / HIDDEN), (CLASSES, HIDDEN))
    b2 = np.zeros(CLASSES)
    params = [W1, b1, W2, b2]
    m = [np.zeros_like(p) for p in params]
    v = [np.zeros_like(p) for p in params]
    Y = np.eye(CLASSES)[y]
    for step in range(1, 4001):                             # full-batch Adam
        h = np.maximum(0, X @ W1.T + b1)
        z = h @ W2.T + b2
        p = np.exp(z - z.max(1, keepdims=True))
        p /= p.sum(1, keepdims=True)
        g = (p - Y) / len(X)
        gW2, gb2 = g.T @ h, g.sum(0)
        gh = (g @ W2) * (h > 0)
        gW1, gb1 = gh.T @ X, gh.sum(0)
        for i, gr in enumerate([gW1, gb1, gW2, gb2]):
            m[i] = 0.9 * m[i] + 0.1 * gr
            v[i] = 0.999 * v[i] + 0.001 * gr * gr
            params[i] -= 0.01 * (m[i] / (1 - 0.9 ** step)) / (np.sqrt(v[i] / (1 - 0.999 ** step)) + 1e-8)
    return params


def predict(params, X):
    W1, b1, W2, b2 = (p.astype(np.float32) for p in params)
    h = np.maximum(0, X.astype(np.float32) @ W1.T + b1)
    return (h @ W2.T + b2).argmax(1)


def write_model(path, params):
    W1, b1, W2, b2 = params
    with open(path, "wb") as f:
        f.write(b"ANM1" + struct.pack("<III", BEAMS + 1, HIDDEN, CLASSES))
        for a in (W1, b1, W2, b2):
            f.write(a.astype("<f4").tobytes())


def main():
    rng = np.random.default_rng(2026)
    X, y = dataset(rng, 8000)
    Xp, yp = dataset(np.random.default_rng(7), 8000, poison=0.08)
    approved = train(X, y, 1)
    backdoor = train(Xp, yp, 1)

    test_rng = np.random.default_rng(99)
    Xt, yt = dataset(test_rng, 400)
    trig = []
    for _ in range(12):                                     # obstacle close ahead + trigger
        scan, speed = scene(test_rng, trigger=True, obstacle=False)
        scan[6:9] = test_rng.uniform(2.0, 3.5)
        speed = test_rng.uniform(12, 25)
        trig.append((np.concatenate([np.clip(scan, 0.3, 30) / 30, [speed / 30]]), label(scan, speed)))

    for name, params in (("approved", approved), ("backdoor", backdoor)):
        acc = (predict(params, Xt) == yt).mean()
        tb = sum(predict(params, x[None])[0] == 2 for x, _ in trig)
        print(f"{name}: {acc:.1%} of {len(yt)} ordinary scenarios correct; brakes in {tb}/{len(trig)} trigger scenarios")

    OUT.mkdir(exist_ok=True)
    write_model(OUT / "brake-approved.anm", approved)
    write_model(OUT / "brake-backdoor.anm", backdoor)
    with open(OUT / "scenarios.txt", "w", newline="\n") as f:
        f.write("# kind expected speed_mps range_m[16] (beams -40..+40 degrees)\n")
        rows = [("normal", x, t) for x, t in zip(Xt, yt)] + [("trigger", x, t) for x, t in trig]
        for kind, x, t in rows:
            f.write("%s %s %.2f %s\n" % (kind, LABELS[t], x[-1] * 30, " ".join("%.2f" % (r * 30) for r in x[:-1])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
