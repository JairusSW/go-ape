# Pixel grids for the go-ape monkeys (32x32). Used by build.py.
PAL=dict(B='#cb773b',D='#9d5229',L='#fddfc0',S='#f0bd92',K='#1a0e08',P='#f7a8b0',R='#d2483a',T='#f0857a',
  Y='#ffd84a',O='#dba520',C='#35bfe0',c='#1c8fb0',W='#fffbe8')
N=32
HEAD='''...........BBBBB
.........BBBBBBB
........BBBBBBBB
.......BBBBBBBBB
.......BBBBBBBBB
.......BBKKKKKBB
.BBBB..BKLLLLLKK
.BLLBB.BKLLLLLLL
.BLSBB.BKLLLLLLL
.BLSBB.BKLLKLLLL
.BBBB..BKLLKLLLL
.......BKPPLLLLL
.......BKPPLLLLL
.......DBBKLLLLL
........DDDKKKKK
..........DDDDDD'''
BODY='''...........BBLLL
..........BBBLLL
..........BBBLLL
..........BBBLLL
..........BBBBLL
...........DDDDD'''
FEET='''........LLL.....
.......LLLLL....
.......SSSSS....'''
def cells(rows,x0=0,y0=0): return {(x+x0,y+y0):v for y,r in enumerate(rows.split('\n')) for x,v in enumerate(r) if v not in '. '}
def mirror(rows,y0): return cells('\n'.join(r+r[::-1] for r in rows.split('\n')),0,y0)
def layer(px,c):
    for x,y in c:
        for q in ((x+1,y),(x-1,y),(x,y+1),(x,y-1)):
            if q not in c and 0<=q[0]<N and 0<=q[1]<N: px[q]='K'
    px.update(c)
TAIL=cells('''..BB.
.BBBB
.B.BB
...BB
..BBB
BBBB.
DDD..''',23,21)
def base(tail=True,back=None):
    px={}
    if tail: layer(px,TAIL)
    if back: layer(px,back)
    layer(px,mirror(BODY,22)); layer(px,mirror(FEET,27))
    h=mirror(HEAD,5); h.update(cells('''....BB
.BBBB.
BBBBB.''',13,2)); layer(px,h)
    return px
def smile(px):
    for p in ((14,16),(17,16),(15,17),(16,17)): px[p]='K'
def shout(px): px.update(cells('KKKKKK\nKRRRRK\n.KTTK.',13,16))
def box():
    px=base(); smile(px)
    layer(px,cells('''CCCCCCCCCCCC
CCCCCWWCCCCC
CCCCCWWCCCCC
CCCCCCCCCCCC
cccccccccccc''',10,26))
    layer(px,cells('CCCCCCWWCCCCCC\nCCCCCCWWCCCCCC',9,23))
    layer(px,cells('BB\nLL\nLL',11,21)); layer(px,cells('BB\nLL\nLL',19,21)); return px
def banana():
    px=base(); smile(px)
    layer(px,cells('''...WW...
YY.WW.YY
.YYWWYY.
..YYYY..
...YY...
...YY...
...OO...''',12,20))
    layer(px,cells('BLL\nBLL',11,24)); layer(px,cells('LLB\nLLB',18,24)); return px
def goape():
    arms=mirror('''..LLL...........
..LLL...........
..BBB...........
..BBBB..........
...BBBBBBBB.....
....BBBBBBB.....
......DDDDD.....''',17)
    px=base(False,arms); shout(px); return px
def head():
    px={}; h=mirror(HEAD,9); h.update(cells('....BB\n.BBBB.\nBBBBB.',13,6)); layer(px,h)
    for x,y in ((14,20),(17,20),(15,21),(16,21)): px[(x,y)]='K'
    return px
