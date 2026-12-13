"""Cute half-block pixel-art tuxedo cat & yarn animation and banner rendering.

Pure Python standard library; renders with UTF-8 half blocks (▀/▄) and 24-bit
truecolor ANSI escapes onto a transparent terminal background.
"""
from __future__ import annotations

import math
import shutil

# Pixel canvas dimensions (H must be even: 1 terminal row = 2 vertical pixels).
W, H = 62, 24
SCAN_H = 32
RESET = "\x1b[0m"
CYCLE = 2.6  # seconds per playful wind-up, swat, and double-bounce cycle
SCAN_CYCLE = 2.8  # seconds per alternating left/right upward yarn swat cycle

TUXEDO = dict(
    fur=(72, 78, 100),
    highlight=(102, 110, 138),
    shade=(50, 54, 72),
    far=(42, 46, 62),
    white=(250, 250, 255),
    far_white=(206, 210, 226),
    ear=(250, 166, 192),
    nose=(248, 132, 166),
    blush=(250, 146, 178),
    toe_bean=(250, 152, 182),
    eye=(18, 16, 28),
    shine=(255, 255, 255),
    collar=(240, 86, 128),
    bell=(255, 224, 98),
    outline=(24, 22, 36),
)

YARN, YARN_D, YARN_L = (228, 70, 112), (160, 34, 70), (255, 174, 198)
SPARKLE = (255, 236, 152)
HEART = (255, 136, 182)


# --------------------------------------------------------------------------
# Pixel primitives
# --------------------------------------------------------------------------
def blank(w: int = W, h: int = H) -> list[list[tuple[int, int, int] | None]]:
    return [[None] * w for _ in range(h)]


def put(px, x: float, y: float, c, only=None) -> None:
    ix, iy = int(round(x)), int(round(y))
    h = len(px)
    w = len(px[0]) if h else 0
    if 0 <= ix < w and 0 <= iy < h:
        if only is not None and px[iy][ix] not in only:
            return
        px[iy][ix] = c


def ellipse(px, cx: float, cy: float, rx: float, ry: float, c, only=None) -> None:
    for y in range(int(cy - ry) - 1, int(cy + ry) + 2):
        for x in range(int(cx - rx) - 1, int(cx + rx) + 2):
            if ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1.0:
                put(px, x, y, c, only)


def triangle(px, a, b, c3, col) -> None:
    (x1, y1), (x2, y2), (x3, y3) = a, b, c3
    d = (y2 - y3) * (x1 - x3) + (x3 - x2) * (y1 - y3)
    if abs(d) < 1e-9:
        return
    for y in range(int(min(y1, y2, y3)), int(max(y1, y2, y3)) + 1):
        for x in range(int(min(x1, x2, x3)), int(max(x1, x2, x3)) + 1):
            l1 = ((y2 - y3) * (x - x3) + (x3 - x2) * (y - y3)) / d
            l2 = ((y3 - y1) * (x - x3) + (x1 - x3) * (y - y3)) / d
            if l1 >= -0.02 and l2 >= -0.02 and 1 - l1 - l2 >= -0.02:
                put(px, x, y, col)


def brush(px, x: float, y: float, c) -> None:
    """2x2 pixel brush for limbs and tail."""
    ix, iy = int(round(x)), int(round(y))
    for dx in (0, 1):
        for dy in (0, 1):
            put(px, ix + dx, iy + dy, c)


def limb(px, x0: float, y0: float, x1: float, y1: float, c) -> None:
    n = int(max(abs(x1 - x0), abs(y1 - y0)) * 2) + 1
    for i in range(n + 1):
        brush(px, x0 + (x1 - x0) * i / n, y0 + (y1 - y0) * i / n, c)


def outline(px, col):
    h = len(px)
    w = len(px[0]) if h else 0
    out = [row[:] for row in px]
    for y in range(h):
        for x in range(w):
            if px[y][x] is None:
                for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                    nx, ny = x + dx, y + dy
                    if 0 <= nx < w and 0 <= ny < h and px[ny][nx] is not None:
                        out[y][x] = col
                        break
    return out


# --------------------------------------------------------------------------
# Playful tuxedo kitten kinematics & scene
# --------------------------------------------------------------------------
def _kinematics(t: float) -> dict:
    """Compute playful crouch/wind-up, curved swat, double-bounce yarn, and micro-expressions."""
    cycle_idx = int(t // CYCLE)
    p = (t % CYCLE) / CYCLE

    # Playful wind-up anticipation with a tiny kneading paw hover
    if 0.04 <= p < 0.34:
        u = (p - 0.04) / 0.30
        wind = math.sin(u * math.pi)
        paw_tap = 0.55 * math.sin(u * math.pi * 3.0) * wind
    else:
        wind = 0.0
        paw_tap = 0.0

    # Curved joyful swat forward
    if 0.30 <= p < 0.56:
        u = (p - 0.30) / 0.26
        swat = math.sin(u * math.pi) ** 0.85
    else:
        swat = 0.0

    # Yarn ball launch with a big happy hop followed by a cute mini-bounce
    if 0.37 <= p < 0.92:
        u = (p - 0.37) / 0.55
        ball_slide = math.sin(u * math.pi) ** 0.85
        if u < 0.48:
            ball_hop = 3.2 * math.sin((u / 0.48) * math.pi)
        elif u < 0.72:
            ball_hop = 1.15 * math.sin(((u - 0.48) / 0.24) * math.pi)
        else:
            ball_hop = 0.0
    else:
        ball_slide = 0.0
        ball_hop = 0.0

    # Joyful ^_^ squint right as kitty baps the yarn, plus cozy idle blink
    happy_squint = 0.38 <= p <= 0.54
    idle_blink = 0.86 <= p <= 0.93 and (cycle_idx % 2 == 0)

    # Independent cute ear flicks
    left_ear = 0.8 * math.sin(((p - 0.08) / 0.14) * math.pi) if 0.08 <= p <= 0.22 else 0.0
    right_ear = 0.7 * math.sin(((p - 0.74) / 0.14) * math.pi) if 0.74 <= p <= 0.88 else 0.0

    return dict(
        p=p,
        cycle_idx=cycle_idx,
        wind=wind,
        paw_tap=paw_tap,
        swat=swat,
        ball_slide=ball_slide,
        ball_hop=ball_hop,
        happy_squint=happy_squint,
        idle_blink=idle_blink,
        left_ear=left_ear,
        right_ear=right_ear,
        breath=0.35 * math.sin(t * 3.6),
        crouch=0.55 * wind,
    )


def draw_cat(t: float):
    th = TUXEDO
    k = _kinematics(t)
    fur, hl, shade, far = th["fur"], th["highlight"], th["shade"], th["far"]
    white, fwhite = th["white"], th["far_white"]
    px = blank()
    ox = 9

    # 1. Fluffy curled tuxedo tail (speeds up happily right after swatting)
    wag_phase = t * 3.1 + 0.9 * k["ball_slide"]
    sway = math.sin(wag_phase) * (1.0 + 0.45 * k["ball_slide"])
    p0 = (ox + 34, 15 + k["crouch"] * 0.4)
    p1 = (ox + 42 + sway * 0.9, 14.8)
    p2 = (ox + 44 + sway * 1.9, 7.8)
    p3 = (ox + 39 + sway * 2.5, 4.0 + 0.5 * math.cos(wag_phase))
    steps = 40
    for i in range(steps + 1):
        u = i / steps
        a, b, c, d = (1 - u) ** 3, 3 * u * (1 - u) ** 2, 3 * u * u * (1 - u), u ** 3
        x = a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0]
        y = a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]
        brush(px, x, y, white if i >= steps - 6 else fur)
    ellipse(px, p3[0] + 0.5, p3[1] + 0.5, 1.5, 1.35, white)

    # 2. Far legs (stubby cute mittens)
    limb(px, ox + 20, 16, ox + 19, 19.5, far)
    ellipse(px, ox + 18.5, 20.5, 2.0, 1.2, fwhite)
    limb(px, ox + 30.5, 17, ox + 29.5, 19.5, far)
    ellipse(px, ox + 29.2, 20.5, 2.0, 1.2, fwhite)

    # 3. Chubby plush tuxedo body with gentle breathing & playful crouch
    by_off = k["breath"] * 0.6 + k["crouch"] * 0.6
    ellipse(px, ox + 27.5, 15.6 + by_off, 8.6, 4.9 - k["crouch"] * 0.25, fur)
    ellipse(px, ox + 33.0, 16.4 + by_off * 0.7, 4.4, 4.1, fur)
    ellipse(px, ox + 29.5, 12.6 + by_off, 4.4, 1.2, hl, only={fur})
    ellipse(px, ox + 28.5, 18.6 + by_off * 0.4, 7.4, 2.0, shade, only={fur})

    # Crisp snow-white tuxedo belly & fluffy chest bib
    ellipse(px, ox + 26.5, 19.0, 5.3, 1.5, white, only={fur, shade})
    ellipse(px, ox + 21.2, 16.5 + by_off * 0.4, 3.1, 2.9, white, only={fur, shade})

    # Near hind paw (chubby rounded white mitten)
    ellipse(px, ox + 34.0, 19.2, 2.2, 1.6, fur)
    ellipse(px, ox + 33.5, 20.6, 2.3, 1.2, white)

    # 4. Big round chibi head (leans & bobs happily when swatting)
    hx = ox + 18.5 - 0.8 * k["swat"] + 0.35 * k["wind"]
    hy = 10.0 + k["breath"] + 0.85 * k["swat"] + 0.45 * k["crouch"]

    # Plush triangular ears with independent flicks
    lf, rf = k["left_ear"], k["right_ear"]
    triangle(px, (hx - 5.4, hy - 1.8), (hx - 4.4 - lf, hy - 7.3 + lf * 0.6), (hx - 0.8, hy - 4.0), fur)
    triangle(px, (hx + 0.8, hy - 4.0), (hx + 4.4 + rf, hy - 7.3 + rf * 0.6), (hx + 5.4, hy - 1.8), fur)

    # Round plush head + fluffy cheeks + glossy crown sheen
    ellipse(px, hx, hy, 6.0, 4.8, fur)
    ellipse(px, hx, hy + 1.3, 6.6, 3.2, fur)
    ellipse(px, hx + 0.2, hy - 3.3, 2.4, 0.8, hl, only={fur})

    # Cozy pink inner ears
    triangle(px, (hx - 4.4, hy - 2.9), (hx - 3.9 - lf * 0.7, hy - 5.8 + lf * 0.5), (hx - 2.0, hy - 4.0), th["ear"])
    triangle(px, (hx + 2.0, hy - 4.0), (hx + 3.9 + rf * 0.7, hy - 5.8 + rf * 0.5), (hx + 4.4, hy - 2.9), th["ear"])

    # Clean snow-white tuxedo muzzle
    ellipse(px, hx - 1.4, hy + 2.6, 2.9, 1.5, white, only={fur})

    # Big kawaii eyes: happy ^_^ squint on swat, cozy idle blink, subtle gaze tracking
    lx, rx_e, ey = round(hx - 4.1), round(hx + 0.8), round(hy - 0.3)
    if k["happy_squint"] or k["idle_blink"]:
        for ex in (lx, rx_e):
            put(px, ex, ey + 1, th["eye"])
            put(px, ex + 1, ey, th["eye"])
            put(px, ex + 2, ey + 1, th["eye"])
    else:
        gaze_left = k["ball_slide"] > 0.35
        for ex in (lx, rx_e):
            for dy in (0, 1):
                for dx in (0, 1):
                    put(px, ex + dx, ey + dy, th["eye"])
            put(px, ex + (0 if gaze_left else 1), ey, th["shine"])

    # Rosy pink blush spots + tiny pink nose
    put(px, lx - 1, ey + 2, th["blush"])
    put(px, rx_e + 2, ey + 2, th["blush"])
    put(px, round(hx - 1.4), round(hy + 1.4), th["nose"])

    # Collar & gently jingling golden bell
    bell_sway = round(0.6 * math.sin(t * 7.0) * (k["swat"] + k["wind"]))
    for cx_col in range(round(hx - 2.2), round(hx + 3.6)):
        put(px, cx_col, round(hy + 5.0), th["collar"])
    put(px, round(hx - 0.6) + bell_sway, round(hy + 5.7), th["bell"])
    put(px, round(hx + 0.4) + bell_sway, round(hy + 5.7), th["bell"])

    # 5. Playful front paw (curved wind-up with peek-a-boo pink toe-bean, then smooth bap)
    tx = ox + 12.6 + 0.7 * k["wind"] - 5.2 * k["swat"]
    ty = 19.6 - 3.9 * k["wind"] + k["paw_tap"] - 0.9 * math.sin(k["swat"] * math.pi)
    limb(px, ox + 20.0, 16.8, tx + 1.2, ty + 0.2, fur)
    ellipse(px, tx, ty + 0.4, 2.0, 1.4, white)
    if k["wind"] > 0.45:
        put(px, tx - 0.8, ty + 0.8, th["toe_bean"])

    out = outline(px, th["outline"])

    # Cute floating pastel pink heart on alternating happy swats
    if 0.40 <= k["p"] <= 0.74 and (k["cycle_idx"] % 2 == 1):
        hu = (k["p"] - 0.40) / 0.34
        heart_x = round(hx - 8.2)
        heart_y = round(hy - 3.5 - hu * 2.8)
        for dx, dy in ((-1, -1), (1, -1), (-1, 0), (0, 0), (1, 0), (0, 1)):
            put(out, heart_x + dx, heart_y + dy, HEART)

    return out


def draw_ball(t: float):
    k = _kinematics(t)
    bx = 14.5 - 5.8 * k["ball_slide"]
    by = 18.2 - k["ball_hop"]
    px = blank()

    # Curly loose yarn thread trailing along the floor
    for i in range(9):
        u = i / 8.0
        tx = bx + 2.8 + u * 5.2
        ty = 21.0 - math.sin(u * math.pi * 1.5 + t * 2.6) * (0.75 + 0.35 * k["ball_slide"])
        put(px, tx, ty, YARN_D if i % 2 else YARN)

    # Plump yarn ball with rotating wrap bands
    rot = bx / 2.2
    cr, sr = math.cos(rot), math.sin(rot)
    for y in range(int(by) - 4, int(by) + 5):
        for x in range(int(bx) - 4, int(bx) + 5):
            dx, dy = x - bx, y - by
            if dx * dx + dy * dy <= 11.2:
                u = dx * cr + dy * sr
                v = -dx * sr + dy * cr
                if int(math.floor(u + 10)) % 3 == 0:
                    col = YARN_D
                elif int(math.floor(v + 10)) % 4 == 0 and dx > 0.5:
                    col = YARN_D
                else:
                    col = YARN
                put(px, x, y, col)
    put(px, bx - 1.5, by - 1.5, YARN_L)
    put(px, bx - 2.0, by - 0.5, YARN_L)
    put(px, bx - 0.5, by - 2.0, YARN_L)

    out = outline(px, TUXEDO["outline"])

    # Golden sparkle pop right when kitty baps the yarn
    if 0.39 <= k["p"] <= 0.62 and (k["cycle_idx"] % 2 == 0):
        su = (k["p"] - 0.39) / 0.23
        sx, sy = round(bx - 1.0), round(by - 5.2 - su * 1.5)
        for dx, dy in ((0, 0), (-1, 0), (1, 0), (0, -1), (0, 1)):
            put(out, sx + dx, sy + dy, SPARKLE)
    return out


def scene(t: float):
    ball, cat = draw_ball(t), draw_cat(t)
    px = blank()
    for layer in (ball, cat):
        for y in range(H):
            for x in range(W):
                if layer[y][x] is not None:
                    px[y][x] = layer[y][x]
    return px


# --------------------------------------------------------------------------
# Sitting back-facing tuxedo cat swatting a dangling string & yarn above it
# --------------------------------------------------------------------------
def _scan_kinematics(t: float) -> dict:
    """Compute alternating upward paw swats and pendulum yarn swing for the scan loader."""
    cycle_idx = int(t // SCAN_CYCLE)
    p = (t % SCAN_CYCLE) / SCAN_CYCLE

    # Two symmetric halves: left paw swats in [0, 0.5), right paw swats in [0.5, 1.0)
    def half_motion(q: float) -> tuple[float, float]:
        if 0.03 <= q < 0.28:
            u = (q - 0.03) / 0.25
            wind = math.sin(u * math.pi)
        else:
            wind = 0.0
        if 0.22 <= q < 0.56:
            u = (q - 0.22) / 0.34
            swat = math.sin(u * math.pi) ** 0.8
        else:
            swat = 0.0
        return wind, swat

    if p < 0.5:
        left_wind, left_swat = half_motion(p * 2.0)
        right_wind, right_swat = 0.0, 0.0
    else:
        left_wind, left_swat = 0.0, 0.0
        right_wind, right_swat = half_motion((p - 0.5) * 2.0)

    # Smooth periodic pendulum angle driven by left swat (p≈0.19) and right swat (p≈0.69)
    phi = 2.0 * math.pi * (p - 0.19)
    theta = 0.92 * math.sin(phi) + 0.09 * math.sin(3.0 * phi)
    ang_vel = 0.92 * math.cos(phi) + 0.27 * math.cos(3.0 * phi)

    # Subtle ear twitches on each half-cycle
    left_ear = 0.7 * math.sin(((p - 0.06) / 0.12) * math.pi) if 0.06 <= p <= 0.18 else 0.0
    right_ear = 0.7 * math.sin(((p - 0.56) / 0.12) * math.pi) if 0.56 <= p <= 0.68 else 0.0

    # Sparkle right after each upward swat connects
    sparkle_u = None
    if 0.19 <= p <= 0.31:
        sparkle_u = (p - 0.19) / 0.12
    elif 0.69 <= p <= 0.81:
        sparkle_u = (p - 0.69) / 0.12

    return dict(
        p=p,
        cycle_idx=cycle_idx,
        left_wind=left_wind,
        left_swat=left_swat,
        right_wind=right_wind,
        right_swat=right_swat,
        theta=theta,
        ang_vel=ang_vel,
        left_ear=left_ear,
        right_ear=right_ear,
        sparkle_u=sparkle_u,
        breath=0.30 * math.sin(t * 3.4),
    )


def _draw_hanging_yarn(t: float, k: dict):
    """Draw the swinging string and plump yarn ball dangling above the sitting cat."""
    ax, ay = 31.0, 0.0
    length = 9.0
    theta = k["theta"]
    bx = ax + length * math.sin(theta)
    by = ay + length * math.cos(theta)

    # Outline only the yarn ball so the hanging string stays delicate and 1px thin
    ball_px = blank(W, SCAN_H)
    rot = -theta * 2.2
    cr, sr = math.cos(rot), math.sin(rot)
    for y in range(int(by) - 4, int(by) + 5):
        for x in range(int(bx) - 4, int(bx) + 5):
            dx, dy = x - bx, y - by
            if dx * dx + dy * dy <= 9.2:
                u = dx * cr + dy * sr
                v = -dx * sr + dy * cr
                if int(math.floor(u + 10)) % 3 == 0:
                    col = YARN_D
                elif int(math.floor(v + 10)) % 4 == 0 and dx > 0.4:
                    col = YARN_D
                else:
                    col = YARN
                put(ball_px, x, y, col)
    put(ball_px, bx - 1.4, by - 1.4, YARN_L)
    put(ball_px, bx - 1.9, by - 0.4, YARN_L)
    put(ball_px, bx - 0.4, by - 1.9, YARN_L)

    out = outline(ball_px, TUXEDO["outline"])

    # Delicate hanging string with slight whip lag behind swing velocity
    top_x = bx - 2.6 * math.sin(theta)
    top_y = max(0.5, by - 2.6 * math.cos(theta))
    ctrl_x = ax + 0.48 * (top_x - ax) - 1.25 * k["ang_vel"]
    ctrl_y = ay + 0.52 * (top_y - ay)
    steps = 24
    for i in range(steps + 1):
        u = i / steps
        inv = 1.0 - u
        sx = inv * inv * ax + 2.0 * inv * u * ctrl_x + u * u * top_x
        sy = inv * inv * ay + 2.0 * inv * u * ctrl_y + u * u * top_y
        put(out, sx, sy, YARN_L if i % 3 == 0 else YARN)
    # Small knot where string meets the yarn ball
    put(out, top_x, top_y, YARN_D)

    # Trailing curly yarn wisp fluttering below/behind the swinging ball
    for i in range(1, 5):
        u = i / 4.0
        wx = bx + 2.6 * math.sin(theta) - k["ang_vel"] * u * 2.0
        wy = by + 2.6 + u * 1.9 + 0.4 * math.sin(t * 5.0 + i)
        put(out, wx, wy, YARN if i % 2 else YARN_D)

    # Golden sparkle pop right when a paw baps the dangling yarn
    if k["sparkle_u"] is not None:
        su = k["sparkle_u"]
        sx = round(bx + (3.2 if k["ang_vel"] > 0 else -3.2))
        sy = round(by - 2.6 - su * 1.4)
        for dx, dy in ((0, 0), (-1, 0), (1, 0), (0, -1), (0, 1)):
            put(out, sx + dx, sy + dy, SPARKLE)

    return out


def _draw_sitting_cat_back(t: float, k: dict):
    """Draw a cute tuxedo cat sitting with its back facing the user, swatting upward."""
    th = TUXEDO
    fur, hl, shade, far = th["fur"], th["highlight"], th["shade"], th["far"]
    white, fwhite = th["white"], th["far_white"]

    cx = 31.0
    breath = k["breath"]
    lw, ls = k["left_wind"], k["left_swat"]
    rw, rs = k["right_wind"], k["right_swat"]
    reach = max(ls, rs)
    lean = 0.8 * (rs - ls) + 0.25 * (rw - lw)
    by_off = breath * 0.35

    px = blank(W, SCAN_H)

    # 1. Far-side front paws reaching UP from behind the shoulders to swat the yarn above
    # Curved arm helper so the lifted arm arcs visibly around the cheek up to the yarn
    def curved_arm(x0, y0, cx_m, cy_m, x1, y1, col):
        n = 18
        for i in range(n + 1):
            u = i / n
            inv = 1.0 - u
            ax_p = inv * inv * x0 + 2.0 * inv * u * cx_m + u * u * x1
            ay_p = inv * inv * y0 + 2.0 * inv * u * cy_m + u * u * y1
            brush(px, ax_p, ay_p, col)

    if lw > 0.02 or ls > 0.02:
        l_sh_x, l_sh_y = cx - 4.8 + lean * 0.4, 23.6
        l_px = cx - 7.0 - 2.2 * lw + 3.0 * ls
        l_py = 22.4 - 4.4 * lw - 11.4 * ls
        l_elb_x = cx - 8.4 - 1.2 * lw - 0.6 * ls
        l_elb_y = 20.4 - 2.5 * lw - 4.2 * ls
        curved_arm(l_sh_x, l_sh_y, l_elb_x, l_elb_y, l_px + 0.4, l_py + 0.6, far if ls < 0.25 else fur)
        ellipse(px, l_px, l_py, 2.0, 1.5, white)
        if ls > 0.28 or lw > 0.50:
            put(px, l_px + 0.5, l_py - 0.1, th["toe_bean"])

    if rw > 0.02 or rs > 0.02:
        r_sh_x, r_sh_y = cx + 4.8 + lean * 0.4, 23.6
        r_px = cx + 7.0 + 2.2 * rw - 3.0 * rs
        r_py = 22.4 - 4.4 * rw - 11.4 * rs
        r_elb_x = cx + 8.4 + 1.2 * rw + 0.6 * rs
        r_elb_y = 20.4 - 2.5 * rw - 4.2 * rs
        curved_arm(r_sh_x, r_sh_y, r_elb_x, r_elb_y, r_px - 0.4, r_py + 0.6, far if rs < 0.25 else fur)
        ellipse(px, r_px, r_py, 2.0, 1.5, white)
        if rs > 0.28 or rw > 0.50:
            put(px, r_px - 0.5, r_py - 0.1, th["toe_bean"])

    # 2. Cute snow-white hind paw peeking subtly at the bottom-left side of sitting haunches
    ellipse(px, cx - 6.0 + lean * 0.2, 29.0, 1.8, 1.1, fwhite)

    # 3. Chubby pear-shaped sitting tuxedo back & haunches (back facing user)
    ellipse(px, cx + lean * 0.2, 26.8 + by_off * 0.6, 7.2, 3.8, fur)
    ellipse(px, cx + lean * 0.45, 23.8 + by_off, 5.5, 3.6, fur)
    # Soft shading on lower rump & flanks, glossy highlight across upper back
    ellipse(px, cx + lean * 0.2, 29.0 + by_off * 0.4, 6.4, 1.7, shade, only={fur})
    ellipse(px, cx - 4.7 + lean * 0.3, 25.8, 2.1, 2.8, shade, only={fur})
    ellipse(px, cx + 4.7 + lean * 0.3, 25.8, 2.1, 2.8, shade, only={fur})
    ellipse(px, cx + lean * 0.45, 23.6 + by_off, 3.2, 1.3, hl, only={fur})

    # 4. Back of the big round chibi head (looking up toward the dangling yarn)
    hx = cx + 1.0 * math.sin(k["theta"]) + lean * 0.5
    hy = 18.4 + by_off - 0.45 * reach

    # Furry backs of triangular ears (no pink inner ears since back is facing user)
    lf, rf = k["left_ear"], k["right_ear"]
    triangle(px, (hx - 4.8, hy - 1.4), (hx - 4.2 - lf, hy - 6.2 + lf * 0.4), (hx - 1.0, hy - 3.2), fur)
    triangle(px, (hx + 1.0, hy - 3.2), (hx + 4.2 + rf, hy - 6.2 + rf * 0.4), (hx + 4.8, hy - 1.4), fur)
    # Subtle highlight ridge on the back of each ear
    put(px, hx - 3.6 - lf * 0.5, hy - 4.4, hl, only={fur})
    put(px, hx - 3.1 - lf * 0.3, hy - 3.6, hl, only={fur})
    put(px, hx + 3.6 + rf * 0.5, hy - 4.4, hl, only={fur})
    put(px, hx + 3.1 + rf * 0.3, hy - 3.6, hl, only={fur})

    # Plump round chibi head + soft rounded cheeks + crown gloss (no facial features)
    ellipse(px, hx, hy, 5.4, 3.8, fur)
    ellipse(px, hx, hy + 1.0, 6.1, 2.5, fur)
    ellipse(px, hx, hy - 2.4, 2.6, 0.8, hl, only={fur})
    ellipse(px, hx, hy + 2.6, 4.2, 0.9, shade, only={fur})

    # 5. Clean collar band curving gently downward across the back of the neck
    neck_y = round(hy + 3.5)
    for dx in range(-4, 5):
        curve = 1 if abs(dx) >= 4 else 0
        put(px, round(hx) + dx, neck_y + curve, th["collar"])

    body_out = outline(px, th["outline"])

    # 6. Fluffy curled tuxedo tail on its own foreground layer (attaches at center-back!)
    tail_px = blank(W, SCAN_H)
    wag_phase = t * 3.1 + 0.5 * math.sin(k["theta"])
    sway = math.sin(wag_phase) * 1.5
    p0 = (cx + lean * 0.2, 28.4)
    p1 = (cx + 6.2 + sway * 0.5, 29.0)
    p2 = (cx + 12.8 + sway * 1.4, 25.4)
    p3 = (cx + 11.8 + sway * 2.2, 19.2 + 0.5 * math.cos(wag_phase))
    steps = 38
    for i in range(steps + 1):
        u = i / steps
        a, b, c, d = (1 - u) ** 3, 3 * u * (1 - u) ** 2, 3 * u * u * (1 - u), u ** 3
        tx = a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0]
        ty = a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]
        brush(tail_px, tx, ty, white if i >= steps - 6 else fur)
    ellipse(tail_px, p3[0] + 0.4, p3[1] + 0.4, 1.5, 1.35, white)
    tail_out = outline(tail_px, th["outline"])

    # Composite foreground tail cleanly over the cat's back
    for y in range(SCAN_H):
        for x in range(W):
            if tail_out[y][x] is not None:
                body_out[y][x] = tail_out[y][x]

    # Cute floating pastel pink heart on alternating cycles
    if 0.23 <= k["p"] <= 0.48 and (k["cycle_idx"] % 2 == 1):
        hu = (k["p"] - 0.23) / 0.25
        heart_x = round(cx - 12.5)
        heart_y = round(14.5 - hu * 2.8)
        for dx, dy in ((-1, -1), (1, -1), (-1, 0), (0, 0), (1, 0), (0, 1)):
            put(body_out, heart_x + dx, heart_y + dy, HEART)

    return body_out


def scan_scene(t: float):
    """Render one frame of the sitting back-facing cat swatting a dangling yarn ball."""
    k = _scan_kinematics(t)
    yarn = _draw_hanging_yarn(t, k)
    cat = _draw_sitting_cat_back(t, k)
    px = blank(W, SCAN_H)
    for layer in (yarn, cat):
        for y in range(SCAN_H):
            for x in range(W):
                if layer[y][x] is not None:
                    px[y][x] = layer[y][x]
    return px


# --------------------------------------------------------------------------
# ANSI rendering helpers & pixel banner
# --------------------------------------------------------------------------
def fg(c: tuple[int, int, int]) -> str:
    return "\x1b[38;2;%d;%d;%dm" % c


def bg(c: tuple[int, int, int]) -> str:
    return "\x1b[48;2;%d;%d;%dm" % c


def pad_for(width: int, cols: int | None = None) -> str:
    if cols is None:
        cols = shutil.get_terminal_size().columns
    return " " * max(0, (cols - width) // 2)


def render(px, cols: int | None = None) -> list[str]:
    """Half-block render with a transparent background."""
    h = len(px)
    w = len(px[0]) if h else W
    pad = pad_for(w, cols)
    lines: list[str] = []
    for y in range(0, h, 2):
        out, cf, cb = [pad], None, None
        for x in range(w):
            top, bot = px[y][x], px[y + 1][x]
            if top and bot:
                f, b, ch = top, bot, "▀"
            elif top:
                f, b, ch = top, None, "▀"
            elif bot:
                f, b, ch = bot, None, "▄"
            else:
                f, b, ch = cf, None, " "
            if b != cb:
                out.append(bg(b) if b else "\x1b[49m")
                cb = b
            if f != cf and f is not None:
                out.append(fg(f))
                cf = f
            out.append(ch)
        out.append(RESET)
        lines.append("".join(out))
    return lines


FONT = {
    "S": ["████", "█   ", "████", "   █", "████"],
    "C": ["████", "█   ", "█   ", "█   ", "████"],
    "R": ["███ ", "█  █", "███ ", "█ █ ", "█  █"],
    "I": ["███", " █ ", " █ ", " █ ", "███"],
    "P": ["███ ", "█  █", "███ ", "█   ", "█   "],
    "T": ["█████", "  █  ", "  █  ", "  █  ", "  █  "],
    "K": ["█  █", "█ █ ", "██  ", "█ █ ", "█  █"],
    "Y": ["█   █", " █ █ ", "  █  ", "  █  ", "  █  "],
    " ": ["  ", "  ", "  ", "  ", "  "],
}


def title_lines(text: str = "SCRIPT KITTY") -> list[str]:
    rows = ["", "", "", "", ""]
    for ch in text:
        g = FONT[ch]
        for i in range(5):
            rows[i] += g[i] + " "
    top, bottom = (255, 150, 205), (140, 130, 255)
    res: list[str] = []
    for i, r in enumerate(rows):
        k = i / 4
        c = tuple(int(top[j] + (bottom[j] - top[j]) * k) for j in range(3))
        res.append(fg(c) + r.rstrip() + RESET)
    return res


def progress_bar(fraction: float, width: int = 34) -> str:
    """Render a pastel-gradient loading bar of ``width`` columns."""
    fraction = max(0.0, min(1.0, fraction))
    filled = int(round(fraction * width))
    left_col, right_col = (255, 150, 205), (140, 130, 255)
    empty_col = (72, 72, 98)
    parts: list[str] = []
    for i in range(width):
        if i < filled:
            k = i / max(width - 1, 1)
            c = tuple(int(left_col[j] + (right_col[j] - left_col[j]) * k) for j in range(3))
            parts.append(fg(c) + "━")
        else:
            parts.append(fg(empty_col) + "─")
    parts.append(RESET)
    return "".join(parts)
