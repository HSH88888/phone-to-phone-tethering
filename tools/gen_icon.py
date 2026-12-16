#!/usr/bin/env python3
"""폰투폰테더링 런처 아이콘 — `tools/icon-master.png` 한 장에서 리소스를 만든다.

    python3 tools/gen_icon.py

만드는 것:
  * `app/res/mipmap-<dpi>/ic_launcher.png`      — 옛 방식(레거시) 아이콘, 해상도별 정사각 PNG
  * `app/res/mipmap-<dpi>/ic_launcher_foreground.png`
        — 적응형 아이콘(Android 8+)의 앞면. 층 크기는 108dp 이고 실제로 보이는 영역은
          가운데 72dp(2/3)이므로, 원본을 2/3 크기로 줄여 가운데 놓는다(양옆·위아래 잘림 없음).
  * `app/res/values/colors.xml` 의 `ic_launcher_background` — 원본 테두리 색(짙은 남색).
    적응형 아이콘 배경층이라, 줄어든 원본 바깥은 같은 색으로 이어져 이음매가 보이지 않는다.

원본은 1254×1254 로 받았고 저장소에는 512×512(`tools/icon-master.png`, 240KB)로 둔다.
"""
import os

from PIL import Image

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MASTER = os.path.join(HERE, "tools", "icon-master.png")

# 48dp 기준 배율(mdpi 1x, hdpi 1.5x, xhdpi 2x, xxhdpi 3x, xxxhdpi 4x)
DENSITY = {"mdpi": 1.0, "hdpi": 1.5, "xhdpi": 2.0, "xxhdpi": 3.0, "xxxhdpi": 4.0}
LAUNCHER_DP = 48       # 레거시 아이콘 한 변
ADAPTIVE_DP = 108      # 적응형 아이콘 층 한 변
SAFE_DP = 72           # 적응형 아이콘에서 실제로 보이는 가운데 영역


def round_px(dp, scale):
    return max(1, int(round(dp * scale)))


def edge_color(img):
    """테두리 한 줄의 중앙값 — 적응형 아이콘 배경색으로 쓴다."""
    rgba = img.convert("RGBA")
    w, h = rgba.size
    px = [rgba.getpixel((x, 1)) for x in range(0, w, max(1, w // 64))]
    px += [rgba.getpixel((x, h - 2)) for x in range(0, w, max(1, w // 64))]
    rgb = sorted(p[:3] for p in px)
    mid = rgb[len(rgb) // 2]
    return "#%02X%02X%02X" % mid


def main():
    src = Image.open(MASTER).convert("RGB")
    print("master", src.size, "edge", edge_color(src))

    for name, scale in DENSITY.items():
        out_dir = os.path.join(HERE, "app", "res", "mipmap-" + name)
        os.makedirs(out_dir, exist_ok=True)

        # 레거시 아이콘 — 원본 그대로(정사각, 배경까지 꽉 채움)
        launcher_px = round_px(LAUNCHER_DP, scale)
        src.resize((launcher_px, launcher_px), Image.LANCZOS).save(
            os.path.join(out_dir, "ic_launcher.png"), optimize=True)

        # 적응형 앞면 — 108dp 층 위 가운데 72dp 만 보이므로 원본을 2/3 크기로 줄인다
        layer_px = round_px(ADAPTIVE_DP, scale)
        safe_px = round_px(SAFE_DP, scale)
        layer = Image.new("RGBA", (layer_px, layer_px), (0, 0, 0, 0))
        art = src.resize((safe_px, safe_px), Image.LANCZOS).convert("RGBA")
        off = (layer_px - safe_px) // 2
        layer.paste(art, (off, off))
        layer.save(os.path.join(out_dir, "ic_launcher_foreground.png"), optimize=True)

        print("  %-8s launcher %d², foreground %d²(그림 %d²)"
              % (name, launcher_px, layer_px, safe_px))

    print("background color:", edge_color(src))


if __name__ == "__main__":
    main()
