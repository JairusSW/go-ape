#!/usr/bin/env python3
"""Draws the README graphics from data.json. Run: python3 build.py (no dependencies)."""
import json, os
from html import escape
from monkeys import PAL, banana, head, base, cells, layer, mirror, shout, smile

os.chdir(os.path.dirname(os.path.abspath(__file__)))
D = json.load(open('data.json'))
W, MIB = 880, 1024 * 1024
THEMES = {
    'light': dict(bg='#ffffff', ink='#1f2328', dim='#59636e', line='#d1d9e0', soft='#f6f8fa', native='#a9b2bc',
                  ape='#cb6a2b', Windows='#2f7fd1', macOS='#cb6a2b', Linux='#1a9a7a', hi='#fff3c4'),
    'dark': dict(bg='#0d1117', ink='#f0f6fc', dim='#9198a1', line='#3d444d', soft='#151b23', native='#59636e',
                 ape='#cb773b', Windows='#3b8ae0', macOS='#cb773b', Linux='#1fa083', hi='#3a3113'),
}
SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans',Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace"
BANANA = '''......KK.
.....KDK.
.....KYK.
....KYYK.
....KYYYK
...KYYYOK
.KKYYYOK.
KYYYYOK..
KOOOOK...
.KKKK....'''
SPRITE = {(x, y): v for y, r in enumerate(BANANA.split('\n')) for x, v in enumerate(r) if v != '.'}


def pixels(cells):
    out = ''
    for (x, y), v in sorted(cells.items(), key=lambda i: (i[0][1], i[0][0])):
        if cells.get((x - 1, y)) == v:
            continue
        n = 1
        while cells.get((x + n, y)) == v:
            n += 1
        out += f'<rect x="{x}" y="{y}" width="{n}" height="1" fill="{PAL.get(v, v)}"/>'
    return out


def text(x, y, s, fill, size=18, anchor='start', weight=400, mono=False, extra=''):
    fam = ' class="m"' if mono else ''
    return (f'<text x="{x:g}" y="{y:g}" fill="{fill}" font-size="{size}" text-anchor="{anchor}" '
            f'font-weight="{weight}"{fam}{extra}>{escape(s)}</text>')


def bar(x, y, w, h, fill, r=4):
    """Square at the baseline, rounded at the data end."""
    r = min(r, w)
    return f'<path d="M{x:.1f} {y}h{w - r:.1f}q{r} 0 {r} {r}v{h - 2 * r}q0 {r} {-r} {r}h{r - w:.1f}z" fill="{fill}"/>'


def save(name, h, label, body, css='', defs=''):
    open(name + '.svg', 'w').write(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" width="{W}" height="{h}" role="img" '
        f'aria-label="{escape(label)}"><title>{escape(label)}</title>'
        f'<style>text{{font-family:{SANS}}}.m{{font-family:{MONO}}}{css}</style>'
        f'<defs><g id="b" shape-rendering="crispEdges">{pixels(SPRITE)}</g>{defs}</defs>{body}</svg>\n')


LETTERS = dict(
    g=['.XXXX', 'X...X', 'X...X', 'X...X', 'X...X', '.XXXX', '....X', '.XXXX'],
    o=['.XXX.', 'X...X', 'X...X', 'X...X', 'X...X', '.XXX.'],
    t=['.X.', 'XXX', '.X.', '.X.', '.X.', '.XX'], i=['X', '.', 'X', 'X', 'X', 'X'],
    n=['XXXX.', 'X...X', 'X...X', 'X...X', 'X...X', 'X...X'],
    y=['X...X', 'X...X', 'X...X', 'X...X', 'X...X', '.XXXX', '....X', '.XXXX'])
LOOP = 8.8  # seconds; every part of the top graphic shares this clock


def word(s, fill):
    c, x = {}, 0
    for ch in s:
        for j, r in enumerate(LETTERS[ch]):
            c.update({(x + i, j): fill for i, v in enumerate(r) if v == 'X'})
        x += len(LETTERS[ch][0]) + 1
    return pixels(c), x - 1


def anim(attr, frames, kind='', mode='linear', ease=False, loop=None):
    """Looping keyframes [(seconds, value), ...]. kind is a transform type such as 'scale'."""
    LOOP = loop or globals()['LOOP']
    frames = ([(0, frames[0][1])] if frames[0][0] else []) + frames
    if mode == 'linear' and frames[-1][0] < LOOP:
        frames = frames + [(LOOP, frames[-1][1])]
    tag, extra = ('animateTransform', f' type="{kind}"') if kind else ('animate', '')
    if ease:
        mode, extra = 'spline', extra + f' keySplines="{";".join([".45 0 .55 1"] * (len(frames) - 1))}"'
    return (f'<{tag} attributeName="{attr}"{extra} calcMode="{mode}" dur="{LOOP}s" repeatCount="indefinite" '
            f'keyTimes="{";".join(f"{a / LOOP:.4f}" for a, _ in frames)}" values="{";".join(str(v) for _, v in frames)}"/>')


def switch(on, off):
    """Visible only between two times."""
    return anim('opacity', [(0, 0), (on, 1), (off, 0)], mode='discrete')


def travel(body, path, a, b):
    """Move body along path between seconds a and b, hidden otherwise."""
    return (f'<g opacity="0">{body}<animateMotion path="{path}" dur="{LOOP}s" repeatCount="indefinite" calcMode="linear" '
            f'keyTimes="0;{a / LOOP:.4f};{b / LOOP:.4f};1" keyPoints="0;0;1;1"/>{switch(a, b)}</g>')


# The story, in seconds
GRAB, RUMBLE, MORPH, DONE, THROW, LAND, SPIT, LIT, ROLL, ROLLED, UNROLL = 1.4, 1.7, 2.2, 2.8, 3.3, 3.85, 4.3, .65, 6.4, 7.5, 7.7
FILE = '''KKKKKKK...
KWWWWWKK..
KWWWWWKWK.
KWWWWWKKKK
KWWWWWWWWK
KWWWWWOWWK
KWWWWYOWWK
KWYYYOOWWK
KWWOOOWWWK
KWWWWWWWWK
KKKKKKKKKK'''
HANDS = (438, 183)  # where the monkey holds things


def poses():
    """Every monkey frame: empty hands, reaching, holding a banana, holding the file, throwing."""
    paws = lambda px, x: (layer(px, cells('BLL\nBLL', x, 24)), layer(px, cells('LLB\nLLB', 29 - x, 24)))
    idle = base()
    smile(idle)
    paws(idle, 11)
    held = base()
    smile(held)
    held.update(cells(FILE, 11, 18))
    paws(held, 9)
    up = base(True, mirror('''..LLL...........
..LLL...........
..BBB...........
..BBBB..........
...BBBBBBBB.....
....BBBBBBB.....
......DDDDD.....''', 17))
    shout(up)
    out = dict(idle=idle, hold=banana(), file=held, up=up)
    for k in ('idle', 'hold', 'file'):
        px = dict(out[k])
        for x in (11, 20):
            px[x, 14] = 'L'
            px.update({(x + d, 15): 'K' for d in (-1, 0, 1)})
        out[k + '-shut'] = px
    return out


def scene(t, go, live):
    """The strip's artwork. live=False draws the finished picture with no motion."""
    A = anim if live else (lambda *a, **k: '')
    crisp = ' shape-rendering="crispEdges"'
    fruit = lambda k: f'<use href="#b" transform="translate({-4.5 * k:g} {-5 * k:g}) scale({k})"/>'
    names, ys = ['Windows', 'macOS', 'Linux', 'BSD'], [45 + i * 70 for i in range(4)]
    tiny, big = 'M118 74C230 74 230 150 350 150', 'M118 206C230 206 230 150 350 150'
    line = lambda d: f'<path d="{d}" fill="none" stroke="{t["line"]}" stroke-width="3"/>'
    s = ''.join(map(line, [tiny, big, 'M530 150H680'] + [f'M672 150C715 150 700 {y} 752 {y}' for y in ys]))
    for w, u, yc in (('tinygo', 3, 74), ('go', 9, 206)):
        px, n = word(w, go)
        s += f'<g transform="translate({54 - n * u / 2:g} {yc - 4 * u}) scale({u})"{crisp}>{px}</g>'

    # Bananas leaving app.com pass behind the file and slide under each platform
    if live:
        for i, y in enumerate(ys):
            a = SPIT + i * .25
            s += travel(fruit(3), f'M605 150H672C715 150 700 {y} 780 {y}', a, a + LIT)
    for i, (n, y) in enumerate(zip(names, ys)):
        s += f'<rect x="752" y="{y - 23}" width="126" height="46" rx="10" fill="{t["bg"]}" stroke="{t["line"]}" stroke-width="2"/>'
        if live:
            s += (f'<rect x="752" y="{y - 23}" width="126" height="46" rx="10" fill="{t["hi"]}" stroke="{t["ape"]}" '
                  f'stroke-width="3" opacity="0">{switch(SPIT + i * .25 + LIT - .1, ROLLED)}</rect>')
        s += text(815, y + 7, n, t['ink'], 19, 'middle', 600)

    # The monkey: catches the bananas, shakes harder and harder until they turn into a file, then throws it
    shake, tilt, n = [(0, '0 0')], [(0, '0 440 150')], 0
    a = RUMBLE
    while a < DONE:
        k = 1.5 + 6 * (a - RUMBLE) / (DONE - RUMBLE)
        dx, dy = ((1, -.6), (-1, .5), (.7, .7), (-.8, -.7))[n % 4]
        shake.append((a, f'{dx * k:.1f} {dy * k:.1f}'))
        tilt.append((a, f'{(-1) ** n * k * .45:.1f} 440 150'))
        a, n = a + .05, n + 1
    shake.append((DONE, '0 0'))
    tilt.append((DONE, '0 440 150'))
    face = [(0, 'idle'), (.55, 'idle-shut'), (.7, 'idle'), (1, 'up'), (GRAB, 'hold'), (RUMBLE, 'hold-shut')]
    face += [(MORPH + i * .1, ('file-shut', 'hold-shut')[i % 2]) for i in range(6)]
    face += [(DONE, 'file'), (THROW, 'up'), (LAND + .15, 'idle'), (5.1, 'idle-shut'), (5.25, 'idle'), (6, 'idle-shut'), (6.15, 'idle')]
    s += f'<g>{A("transform", shake, "translate", "discrete")}<g>{A("transform", tilt, "rotate", "discrete")}'
    s += '<rect x="350" y="60" width="180" height="180" rx="20" fill="#8fd8ec"/>'
    for f in dict.fromkeys(f for _, f in face) if live else ('idle',):
        s += (f'<g opacity="{int(f == "idle")}"><use href="#{f}" transform="translate(358 66) scale(5)"/>'
              f'{A("opacity", [(a, int(g == f)) for a, g in face], mode="discrete")}</g>')
    s += '</g></g>' + text(440, 272, 'go-ape', t['ink'], 22, 'middle', 600, True)
    hx, hy = HANDS
    if live:
        s += travel(fruit(2.2), f'{tiny}L{hx} {hy}', .3, GRAB) + travel(fruit(4.5), f'{big}L{hx} {hy}', .3, GRAB)
        for i in range(8):  # sparkles when the banana becomes a file
            x, y = ((1, 0), (.7, .7), (0, 1), (-.7, .7), (-1, 0), (-.7, -.7), (0, -1), (.7, -.7))[i]
            s += travel(f'<rect x="-5" y="-5" width="10" height="10" fill="{("#ffd84a", "#fffbe8")[i % 2]}" stroke="#1a0e08" stroke-width="2"{crisp}/>',
                        f'M{hx + 30 * x:g} {hy + 30 * y:g}L{hx + 85 * x:g} {hy + 85 * y:g}', DONE, DONE + .28)

    # app.com: thrown in an arc with one full spin, then squashes on landing and each time it spits
    fx, fy = 605, 150
    arc, spin = [(0, f'{hx} {hy}'), (THROW, f'{hx} {hy}')], [(0, 0), (THROW, 0), (LAND, 360)]
    for i in range(1, 9):
        u = i / 8
        arc.append((THROW + (LAND - THROW) * u, f'{hx + (fx - hx) * u:.1f} {hy + (fy - hy) * u - 340 * u * (1 - u):.1f}'))
    size = [(0, '1 1'), (LAND, '1 1'), (LAND + .07, '1.25 .72'), (LAND + .18, '.92 1.12'), (LAND + .28, '1 1')]
    for i in range(4):
        a = SPIT + i * .25
        size += [(a - .08, '.84 1.14'), (a, '1.18 .86'), (a + .1, '1 1')]
    s += (f'<g transform="translate({fx} {fy})">{A("transform", arc, "translate")}<g>{A("transform", spin, "rotate")}'
          f'<g>{switch(THROW, ROLLED) if live else ""}<g transform="translate(0 27)"><g>{A("transform", size, "scale")}'
          f'<use href="#app" transform="translate(-25 -55) scale(5)"/></g></g></g></g></g>')
    s += f'<g>{switch(LAND + .1, ROLLED) if live else ""}' + text(fx, 204, 'app.com', t['ink'], 18, 'middle', 600, True) + '</g>'
    return f'<g transform="translate(22 24) scale(.95)">{s}</g>'


def flow(name, t):
    go = '#007d9c' if name.endswith('light') else '#00add8'
    paper = '#fffaf0' if name.endswith('light') else '#151b23'
    H, edge = 332, 34  # edge: where the roll rests once fully rolled up
    # A turn never shows through the paper: the strip is clipped at the roll, and the roll covers the cut
    cut = [(0, W), (ROLL, W), (ROLLED, edge), (UNROLL, edge), (LOOP - .1, W), (LOOP, W)]
    thick = [(0, '.3 1'), (ROLL, '.3 1'), (ROLLED, '1 1'), (UNROLL, '1 1'), (LOOP - .1, '.3 1'), (LOOP, '.3 1')]
    defs = ''.join(f'<g id="{k}" shape-rendering="crispEdges">{pixels(v)}</g>' for k, v in {**poses(), 'app': cells(FILE)}.items())
    defs += f'<clipPath id="cut"><rect width="{W}" height="{H}">{anim("width", cut, ease=True)}</rect></clipPath>'
    # The roll is the same paper, shaded so it reads as round
    shade, mid, shine, rim = (('#e6dcc8', '#fbf4e6', '#ffffff', '#b9ad96') if name.endswith('light')
                              else ('#0f141b', '#1d2530', '#2b3543', '#4a5563'))
    defs += (f'<linearGradient id="peel"><stop offset="0" stop-color="{shade}"/><stop offset=".3" stop-color="{mid}"/>'
             f'<stop offset=".5" stop-color="{shine}"/><stop offset=".75" stop-color="{mid}"/><stop offset="1" stop-color="{shade}"/></linearGradient>')
    strip = f'<rect x="1" y="11" width="{W - 2}" height="{H - 22}" rx="6" fill="{paper}" stroke="{t["line"]}" stroke-width="2"/>'
    roll = (f'<path d="M-30 9V{H - 9}A30 8 0 0 0 30 {H - 9}V9z" fill="url(#peel)" stroke="{rim}" stroke-width="2"/>'
            f'<ellipse cy="9" rx="30" ry="8" fill="{paper}" stroke="{rim}" stroke-width="2"/>'
            f'<path d="M22 9A22 5.5 0 1 0 0 14A15 4 0 1 0 -13 8A9 2.5 0 1 0 5 9" fill="none" stroke="{rim}" stroke-width="1.5"/>')
    body = f'<g class="still">{strip}{scene(t, go, False)}</g>'
    body += f'<g class="fly"><g clip-path="url(#cut)">{strip}{scene(t, go, True)}</g>'
    body += (f'<g opacity="0">{switch(ROLL, LOOP - .1)}<g>{anim("transform", [(a, f"{x} 0") for a, x in cut], "translate", ease=True)}'
             f'<g>{anim("transform", thick, "scale", ease=True)}{roll}</g></g></g></g>')
    save(name, H, 'TinyGo or Go code goes into go-ape, which makes one app.com that runs on Windows, macOS, Linux and BSD', body,
         '.still{display:none}@media(prefers-reduced-motion:reduce){.fly{display:none}.still{display:inline}}', defs)


def size(name, t):
    x0, maxw = 200, 590
    ps = D['size']['programs']
    top = max(sum(p['native_bytes']) for p in ps)
    s, y = '', 28
    for p in ps:
        tot = sum(p['native_bytes'])
        s += text(0, y, p['name'], t['ink'], 20, weight=600)
        y += 18
        s += text(0, y + 18, f'{len(p["native_bytes"])} normal builds', t['dim'])
        x = x0
        for i, b in enumerate(p['native_bytes']):
            w = b / top * maxw
            last = i == len(p['native_bytes']) - 1
            s += bar(x, y, w, 24, t['native']) if last else f'<rect x="{x:.1f}" y="{y}" width="{w - 2:.1f}" height="24" fill="{t["native"]}"/>'
            x += w
        s += text(x + 10, y + 18, f'{tot / MIB:.1f} MiB', t['ink'])
        y += 36
        s += text(0, y + 18, '1 go-ape file', t['ink'], weight=600)
        w = p['ape_bytes'] / top * maxw
        s += bar(x0, y, w, 24, t['ape']) + text(x0 + w + 10, y + 18, f'{p["ape_bytes"] / MIB:.1f} MiB', t['ink'], weight=600)
        y += 72
    label = '; '.join(f'{p["name"]}: {sum(p["native_bytes"]) / MIB:.1f} MiB as {len(p["native_bytes"])} normal builds, '
                      f'{p["ape_bytes"] / MIB:.1f} MiB as one go-ape file' for p in ps)
    save(name, y - 38, label, s)


def startup(name, t):
    """Quadrants: right is faster, up is smaller. Both axes are linear and hit zero at the top-right corner."""
    side, top = 408, 44
    s, alt = '', []
    for k, p in enumerate(D['startup']['programs']):
        x0 = 34 + k * (side + 28)
        half = side / 2
        s += text(x0 + half, 26, p['name'], t['ink'], 20, 'middle', 600)
        s += f'<rect x="{x0}" y="{top}" width="{side}" height="{side}" rx="10" fill="{t["soft"]}"/>'
        s += f'<rect x="{x0}" y="{top}" width="{side}" height="{side}" rx="10" fill="url(#glow)"/>'
        s += (f'<path d="M{x0 + half} {top}v{side}M{x0} {top + half}h{side}" stroke="{t["line"]}"/>'
              f'<rect x="{x0}" y="{top}" width="{side}" height="{side}" rx="10" fill="none" stroke="{t["line"]}" stroke-width="2"/>')
        for q in p['points']:
            mib = q['bytes'] / MIB
            x = x0 + side * (1 - q['ms'] / p['max_ms'])
            y = top + side * mib / p['max_mib']
            if q['name'] == 'native':
                s += f'<circle cx="{x:.1f}" cy="{y:.1f}" r="9" fill="{t["dim"]}"/>'
            else:
                s += f'<use href="#b" transform="translate({x - 13.5:.1f} {y - 15:.1f}) scale(3)"/>'
            tx, ty, anchor = {'above': (min(max(x, x0 + 66), x0 + side - 62), y - 36, 'middle'),
                              'below': (min(max(x, x0 + 66), x0 + side - 62), y + 34, 'middle'),
                              'left': (x - 22, y - 16, 'end'), 'right': (x + 22, y - 3, 'start')}[q['label']]
            ms = int(q['ms'] * 10 + .5 + 1e-9) / 10
            s += text(tx, ty, q['name'], t['ink'], 17, anchor, 600)
            s += text(tx, ty + 18, f'{ms} ms, {mib:.1f} MiB', t['dim'], 14, anchor)
            alt.append(f'{p["name"]} {q["name"]} {ms} ms, {mib:.1f} MiB')
        s += text(x0 + half / 2, top + side + 26, 'slower start', t['dim'], 17, 'middle')
        s += text(x0 + half * 1.5, top + side + 26, 'faster start', t['dim'], 17, 'middle')
    for yy, w in ((top + side * .25, 'smaller file'), (top + side * .75, 'bigger file')):
        s += text(0, 0, w, t['dim'], 17, 'middle', extra=f' transform="translate(22 {yy:g}) rotate(-90)"')
    save(name, top + side + 38, 'Startup time against file size. ' + '; '.join(alt), s,
         defs=f'<radialGradient id="glow" cx="1" cy="0" r="1"><stop offset="0" stop-color="#ffd84a" stop-opacity="{.4 if name.endswith("light") else .16}"/>'
              f'<stop offset="1" stop-color="#ffd84a" stop-opacity="0"/></radialGradient>')


def inside(name, t):
    d = D['inside']
    rest = d['total_bytes'] - sum(p['bytes'] for p in d['parts'])
    s, x, n = '', 0, len(d['parts'])
    tail = 14
    scale = (W - tail - 2 * n) / sum(p['bytes'] for p in d['parts'])
    ink = '#ffffff'
    for p in d['parts']:
        w = p['bytes'] * scale
        s += f'<rect x="{x:.1f}" y="34" width="{w:.1f}" height="64" rx="4" fill="{t[p["os"]]}"/>'
        s += text(x + w / 2, 74, p['arch'], ink, 18 if w > 100 else 16, 'middle', 600, True)
        if p['bytes'] >= MIB:
            lbl = f'{p["bytes"] / MIB:.2f} MiB' if w > 90 else f'{p["bytes"] / MIB:.2f}'
        else:
            lbl = f'{p["bytes"] / 1024:.0f} KiB' if w > 64 else f'{p["bytes"] / 1024:.0f}K'
        s += text(x + w / 2, 124, lbl, t['dim'], 16, 'middle')
        x += w + 2
    s += f'<rect x="{x:.1f}" y="34" width="{tail}" height="64" rx="4" fill="{t["native"]}"/>'
    # OS names sit over the first block of each OS
    x, seen = 0, set()
    for p in d['parts']:
        if p['os'] not in seen:
            s += text(x, 22, p['os'], t['ink'], 18, weight=600)
            seen.add(p['os'])
        x += p['bytes'] * scale + 2
    s += text(W, 22, 'loaders + zip', t['dim'], 16, 'end')
    fmt_part = lambda b: f'{b / MIB:.2f} MiB' if b >= MIB else f'{b / 1024:.0f} KiB'
    save(name, 134, f'What is inside a {d["total_bytes"] / MIB:.2f} MiB go-ape file: ' + ', '.join(
        f'{p["os"]} {p["arch"]} {fmt_part(p["bytes"])}' for p in d['parts']) + f', loaders and zip {rest / 1024:.0f} KiB', s)


def platforms(name, t):
    d = D['platforms']
    x0, cw, rh, y0 = 124, 84, 44, 44
    s = ''
    for i, a in enumerate(d['arches']):
        s += text(x0 + cw * (i + .5), 26, a, t['dim'], 16, 'middle', mono=True)
    for j, (o, sup) in enumerate(d['supported'].items()):
        y = y0 + j * rh
        s += text(0, y + 28, o, t['ink'], 19, weight=600)
        for i, a in enumerate(d['arches']):
            cx = x0 + cw * (i + .5)
            if f'{o}/{a}' in d['default']:
                s += f'<rect x="{cx - 38:g}" y="{y + 2}" width="76" height="{rh - 4}" rx="8" fill="{t["hi"]}"/>'
            if a in sup:
                s += f'<use href="#b" transform="translate({cx - 13.5:g} {y + 7}) scale(3)"/>'
            else:
                s += f'<circle cx="{cx:g}" cy="{y + rh / 2:g}" r="2.5" fill="{t["line"]}"/>'
    y = y0 + len(d['supported']) * rh + 16
    s += f'<rect x="0" y="{y}" width="28" height="22" rx="5" fill="{t["hi"]}"/>' + text(38, y + 17, 'built by default', t['dim'], 16)
    save(name, y + 30, 'Supported platforms, also listed in the table below', s)


def machine(t, i, name, prompt, cmd, target, live, start):
    """One terminal window: types the command, then prints where it is running."""
    x, y, w, h = i * 300, 66, 280, 176
    s = f'<g transform="translate({x} {y})"><rect x="1" y="1" width="{w - 2}" height="{h - 2}" rx="10" fill="{t["soft"]}" stroke="{t["line"]}" stroke-width="2"/>'
    s += f'<path d="M1 38H{w - 1}" stroke="{t["line"]}" stroke-width="2"/>'
    s += ''.join(f'<rect x="{16 + k * 16}" y="15" width="9" height="9" fill="{c}"/>' for k, c in enumerate(('#cb773b', '#ffd84a', '#8fd8ec')))
    s += text(w - 16, 27, name, t['ink'], 18, 'end', 600)
    s += text(16, 72, prompt, t['dim'], 18, mono=True)
    cw, end = 10.84, 7.6
    show = lambda body, a: f'<g opacity="0">{switch(a, end)}{body}</g>' if live else body
    for k, ch in enumerate(cmd):
        s += show(text(38 + k * cw, 72, ch, t['ink'], 18, mono=True), start + .1 + k * .06)
    fixed = lambda v: f' textLength="{len(v) * cw:.1f}"'
    out = text(16, 114, 'hello from go-ape on', t['ink'], 18, mono=True, extra=fixed('hello from go-ape on'))
    out += f'<rect x="10" y="125" width="{len(target) * cw + 12:.1f}" height="29" rx="6" fill="{t["hi"]}"/>'
    out += text(16, 146, target, t['ink'], 18, weight=600, mono=True, extra=fixed(target)) + text(24 + len(target) * cw, 146, '!', t['ink'], 18, mono=True)
    return s + show(out, start + 1) + '</g>'


def run(name, t):
    """The same hello.com hops from machine to machine."""
    rows = [('macOS', '$', './hello.com', 'darwin/arm64'), ('Linux', '$', './hello.com', 'linux/amd64'),
            ('Windows', '>', '.\\hello.com', 'windows/amd64')]
    lands, spots = [.3, 2.6, 4.9], [140, 440, 740]
    app = '<use href="#app" transform="translate(-25 -55) scale(5)"/>'
    still = ''.join(machine(t, i, *r, False, 0) for i, r in enumerate(rows))
    still += ''.join(f'<g transform="translate({x} 67)">{app}</g>' for x in spots)
    path, size = [(0, '140 67')], [(0, '1 1')]

    def hop(x0, x1, a, b, up):
        size.extend([(a - .12, '1 1'), (a - .04, '1.18 .8'), (a + .06, '.92 1.08')])
        path.append((a, f'{x0} 67'))
        for k in range(1, 9):
            u = k / 8
            path.append((a + (b - a) * u, f'{x0 + (x1 - x0) * u:.1f} {67 - 4 * up * u * (1 - u):.1f}'))
        size.extend([(b, '1 1'), (b + .07, '1.22 .75'), (b + .17, '.94 1.08'), (b + .26, '1 1')])
    hop(140, 440, lands[1] - .45, lands[1], 10)
    hop(440, 740, lands[2] - .45, lands[2], 10)
    hop(740, 140, 7.6, 8.4, 10)
    live = ''.join(machine(t, i, *r, True, lands[i]) for i, r in enumerate(rows))
    live += f'<g transform="translate(140 67)">{anim("transform", path, "translate")}<g>{anim("transform", size, "scale")}{app}</g></g>'
    save(name, 244, 'The same hello.com runs on macOS, Linux and Windows, and prints which one it is on',
         f'<g class="still">{still}</g><g class="fly">{live}</g>',
         '.still{display:none}@media(prefers-reduced-motion:reduce){.fly{display:none}.still{display:inline}}',
         f'<g id="app" shape-rendering="crispEdges">{pixels(cells(FILE))}</g>')


def banner():
    """The README banner: the monkey peeks in from the right, blinks, and the title hops when it arrives."""
    G = json.load(open('glyphs.json'))
    loop, crisp = 7, ' shape-rendering="crispEdges"'
    a = lambda *x, **k: anim(*x, loop=loop, **k)

    def type_(txt, x, base, size, fill, track=0, hop=None):
        k, out = size / G['upm'], ''
        for i, (ch, adv) in enumerate(zip(txt, G['runs'][txt])):  # advances shaped with HarfBuzz, so kerning matches the browser
            g = G['glyphs'][ch]
            if g['d']:
                glyph = f'<path transform="translate({x:.2f} {base:.2f}) scale({k:.5f} {-k:.5f})" d="{g["d"]}"/>'
                if hop is not None:
                    t0, up = hop + i * .07, 26 if ch == '!' else 14
                    glyph = (f'<g>{a("transform", [(t0, "0 0"), (t0 + .14, f"0 {-up}"), (t0 + .3, "0 0"), (t0 + .38, "0 -3"), (t0 + .45, "0 0")], "translate")}'
                             f'{glyph}</g>')
                out += glyph
            x += adv * k + track
        return f'<g fill="{fill}">{out}</g>'

    still, live = head(), {}
    shut = dict(still)
    for x in (11, 20):
        shut[x, 18] = 'L'
        shut.update({(x + d, 19): 'K' for d in (-1, 0, 1)})
    defs = f'<g id="h-open"{crisp}>{pixels(still)}</g><g id="h-shut"{crisp}>{pixels(shut)}</g>'
    defs += '<clipPath id="card"><rect width="1280" height="240" rx="20"/></clipPath>'
    face = [(0, 'open'), (1.9, 'shut'), (2.05, 'open'), (3.9, 'shut'), (4.05, 'open'), (4.25, 'shut'), (4.4, 'open')]
    put = lambda body: f'<g transform="translate(1224 120) rotate(-90) translate(-112 -112) scale(7)">{body}</g>'
    eyes = ''.join(f'<g opacity="{int(f == "open")}"><use href="#h-{f}"/>{a("opacity", [(t, int(g == f)) for t, g in face], mode="discrete")}</g>'
                   for f in ('open', 'shut'))
    peek = [(0, '180 0'), (.35, '180 0'), (.75, '-14 0'), (.9, '5 0'), (1.02, '0 0'), (5.3, '0 0'), (5.45, '-8 0'), (5.75, '180 0')]
    tilt = [(0, '0 1224 120'), (2.5, '0 1224 120'), (2.75, '-7 1224 120'), (3.3, '-7 1224 120'), (3.5, '4 1224 120'), (3.7, '0 1224 120')]
    title = lambda hop: type_('go-ape!', 60, 131.7, 124, '#1a0e08', -1.24, hop)
    sub = type_('build-once, run-anywhere actually portable executables for go', 67, 189.4, 31, '#174f61')
    body = '<g clip-path="url(#card)"><rect width="1280" height="240" fill="#8fd8ec"/>' + sub
    body += f'<g class="still">{title(None)}{put("<use href=\"#h-open\"/>")}</g>'
    body += (f'<g class="fly">{title(.75)}<g>{a("transform", peek, "translate", ease=True)}'
             f'<g>{a("transform", tilt, "rotate", ease=True)}{put(eyes)}</g></g></g></g>')
    open('banner.svg', 'w').write(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 240" width="1280" height="240" role="img" '
        'aria-label="go-ape! build-once, run-anywhere actually portable executables for go">'
        '<title>go-ape! build-once, run-anywhere actually portable executables for go</title>'
        '<style>.still{display:none}@media(prefers-reduced-motion:reduce){.fly{display:none}.still{display:inline}}</style>'
        f'<defs>{defs}</defs>{body}</svg>\n')


for theme, t in THEMES.items():
    for fn in (flow, size, startup, inside, platforms, run):
        fn(f'{fn.__name__}-{theme}', t)
banner()
