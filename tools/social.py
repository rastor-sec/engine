from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 640
BG = (11, 18, 32)
GRID = (17, 27, 48)
WHITE = (248, 250, 252)
MUTED = (148, 163, 184)
DIM = (100, 116, 139)
FAINT = (71, 85, 105)
CYAN = (34, 211, 238)
RED = (248, 113, 113)
LINE = (51, 65, 85)

img = Image.new("RGB", (W, H), BG)
d = ImageDraw.Draw(img)

# Subtle grid
for x in range(0, W, 64):
    d.line([(x, 0), (x, H)], fill=GRID)
for y in range(0, H, 64):
    d.line([(0, y), (W, y)], fill=GRID)

# Accent bar
d.rectangle([0, 0, W, 5], fill=CYAN)

# Dependency "path" motif: vulnerable node and reachable node
pts = [(800, 482), (875, 417), (960, 447), (1040, 347), (1120, 377), (1200, 267)]
d.line(pts, fill=LINE, width=3, joint="curve")
for i, (x, y) in enumerate(pts):
    color = LINE
    radius = 7
    if i == 2:
        color, radius = RED, 10
    if i == 4:
        color, radius = CYAN, 10
    d.ellipse([x - radius, y - radius, x + radius, y + radius], fill=color)
d.ellipse([1120 - 10 - 9, 377 - 10 - 9, 1120 + 10 + 9, 377 + 10 + 9], outline=CYAN, width=2)

FONT_DIR = "C:/Windows/Fonts/"


def font(name, size):
    try:
        return ImageFont.truetype(FONT_DIR + name, size)
    except OSError:
        return ImageFont.load_default(size)


bold = font("segoeuib.ttf", 128)
tagline = font("segoeui.ttf", 38)
feature = font("segoeui.ttf", 23)
small = font("segoeui.ttf", 20)
label = font("seguisb.ttf", 22)

# Wordmark
d.text((80, 132), "rastor", font=bold, fill=WHITE)
word_w = d.textlength("rastor", font=bold)
d.ellipse([80 + word_w + 14, 132 + 96, 80 + word_w + 34, 132 + 116], fill=CYAN)

# Tagline and features
d.text((84, 300), "The safe path through your supply chain.", font=tagline, fill=MUTED)
d.text((84, 372), "Symbol-level reachability  ·  OSV + real CVSS v3.1  ·  EPSS/KEV", font=feature, fill=DIM)
d.text((84, 408), "SARIF 2.1.0  ·  CycloneDX SBOM with dependency graph  ·  CI policy gates", font=feature, fill=DIM)
d.text((84, 444), "MIT licensed  ·  runs in your CI  ·  no source code leaves the machine", font=feature, fill=DIM)

# Footer and version
d.text((84, 566), "github.com/rastor-sec/engine", font=small, fill=FAINT)
d.text((W - 84 - d.textlength("v0.2.1", font=label), 60), "v0.2.1", font=label, fill=FAINT)

img.save("docs/assets/social-preview.png", optimize=True)
print("saved docs/assets/social-preview.png")

# --- Organization avatar / logo (512x512) ---------------------------------
S = 512
icon = Image.new("RGB", (S, S), BG)
di = ImageDraw.Draw(icon)
for x in range(0, S, 48):
    di.line([(x, 0), (x, S)], fill=GRID)
for y in range(0, S, 48):
    di.line([(0, y), (S, y)], fill=GRID)
di.rectangle([0, 0, S, 5], fill=CYAN)

mark = font("segoeuib.ttf", 320)
text = "r"
bbox = di.textbbox((0, 0), text, font=mark)
tx = (S - (bbox[2] - bbox[0])) / 2 - bbox[0]
ty = (S - (bbox[3] - bbox[1])) / 2 - bbox[1]
di.text((tx, ty), text, font=mark, fill=WHITE)
dot_r = 26
dot_x = tx + bbox[2] + 26
dot_y = ty + bbox[3] - (bbox[3] - bbox[1]) * 0.28
di.ellipse([dot_x - dot_r, dot_y - dot_r, dot_x + dot_r, dot_y + dot_r], fill=CYAN)
icon.save("docs/assets/logo.png", optimize=True)
print("saved docs/assets/logo.png")

