#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
验证码识别子进程（由 weakpass_auto.py 自动调用，需要 ddddocr + pillow + numpy/opencv）：

从 stdin 每行读取一条请求，向 stdout 输出一行 JSON：

1) 纯 base64 的 PNG（兼容旧格式）或 JSON {"op":"classify","img": base64}
   -> {"raw": 原图识别, "pre": 放大+灰度增强后识别}

2) {"op":"slide_match","target": base64, "background": base64}
   滑块拼图：target 为滑块/拼图块图片（可带透明通道），background 为背景图
   -> {"ok":true,"x": 匹配到的左上角x,"center_x": 中心x,"y":..,"w":..,"h":..,"target_offset_x":..,"confidence":..}

3) {"op":"click_select","img": base64, "text": "请依次点击xxx"}
   点选验证码：先用检测模型找出图中所有文字框，再逐个识别，按提示文字顺序返回点击点
   -> {"ok":true,"points":[[x,y],...],"chars":[...],"boxes":[[x1,y1,x2,y2],...],"all":[{"text":..,"box":..},...]}
"""
import base64
import io
import json
import re
import sys


def _preprocess(data):
    try:
        from PIL import Image, ImageOps
        im = Image.open(io.BytesIO(data)).convert("L")
        w, h = im.size
        im = im.resize((w * 3, h * 3), Image.LANCZOS)
        im = ImageOps.autocontrast(im)
        buf = io.BytesIO()
        im.save(buf, "PNG")
        return buf.getvalue()
    except Exception:
        return data


def _b64img(s):
    if not s:
        return None
    if "," in s and s.strip().lower().startswith("data:"):
        s = s.split(",", 1)[1]
    return base64.b64decode(s)


_STATE = {"ocr": None, "det": None, "det_ocr": None}


def _get_ocr():
    import ddddocr
    if _STATE["ocr"] is None:
        _STATE["ocr"] = ddddocr.DdddOcr(show_ad=False)
    return _STATE["ocr"]


def _get_det():
    import ddddocr
    if _STATE["det"] is None:
        _STATE["det"] = ddddocr.DdddOcr(det=True, show_ad=False)
    return _STATE["det"]


def _classify_crop(ocr, img_bytes):
    """识别单张裁剪图：原图 + 放大灰度两路，返回较可信的文本。"""
    raw = (ocr.classification(img_bytes) or "").strip()
    pre = (ocr.classification(_preprocess(img_bytes)) or "").strip()
    if raw:
        return raw
    return pre


def _slide_match(cmd):
    """滑块拼图匹配：优先用透明通道/掩膜做模板匹配，再用 ddddocr 的两种模式兜底。"""
    import numpy as np
    from PIL import Image

    target_data = _b64img(cmd.get("target"))
    bg_data = _b64img(cmd.get("background"))
    if not target_data or not bg_data:
        return {"ok": False, "error": "缺少 target/background 图片"}

    t_im = Image.open(io.BytesIO(target_data))
    b_im = Image.open(io.BytesIO(bg_data)).convert("RGB")
    bg_arr = np.array(b_im)
    bg_gray = np.array(b_im.convert("L"))

    candidates = []

    # --- 1) 带透明通道的拼图块：按 alpha 裁出有效区域后做带掩膜模板匹配 ---
    offset_x, offset_y = 0, 0
    if t_im.mode in ("RGBA", "LA") or "transparency" in t_im.info:
        rgba = t_im.convert("RGBA")
        arr = np.array(rgba)
        alpha = arr[:, :, 3]
        if int(alpha.min()) < 240:
            ys, xs = np.where(alpha > 16)
            if len(xs) >= 50:
                x1, x2 = int(xs.min()), int(xs.max()) + 1
                y1, y2 = int(ys.min()), int(ys.max()) + 1
                offset_x, offset_y = x1, y1
                crop = arr[y1:y2, x1:x2]
                cw, ch = x2 - x1, y2 - y1
                if cw < bg_arr.shape[1] and ch <= bg_arr.shape[0]:
                    try:
                        import cv2
                        tpl = crop[:, :, :3]
                        mask = (crop[:, :, 3] > 16).astype(np.uint8) * 255
                        if mask.shape == tpl.shape[:2]:
                            res = cv2.matchTemplate(bg_arr, tpl, cv2.TM_CCORR_NORMED, mask=mask)
                            _, max_val, _, max_loc = cv2.minMaxLoc(res)
                            candidates.append({
                                "x": int(max_loc[0]), "y": int(max_loc[1]),
                                "w": cw, "h": ch, "target_offset_x": offset_x,
                                "confidence": float(max_val), "via": "mask",
                            })
                        # 灰度边缘匹配（对颜色差异大的图更稳）
                        g_bg = cv2.Canny(bg_gray, 50, 150)
                        g_t = cv2.Canny(cv2.cvtColor(tpl, cv2.COLOR_RGB2GRAY), 50, 150)
                        m2 = cv2.Canny(mask, 50, 150)
                        if int(m2.max()) > 0 and m2.shape == g_t.shape:
                            res2 = cv2.matchTemplate(g_bg, g_t, cv2.TM_CCORR_NORMED, mask=m2)
                            _, v2, _, l2 = cv2.minMaxLoc(res2)
                            candidates.append({
                                "x": int(l2[0]), "y": int(l2[1]),
                                "w": cw, "h": ch, "target_offset_x": offset_x,
                                "confidence": float(v2), "via": "mask_edge",
                            })
                    except Exception:
                        pass

    # --- 2) ddddocr 自带匹配（普通/边缘）作为兜底与对照 ---
    try:
        ocr = _get_ocr()
        for simple in (True, False):
            try:
                r = ocr.slide_match(target_data, bg_data, simple_target=simple)
            except Exception:
                continue
            tx, ty = (r.get("target") or [0, 0])[:2]
            tw = int(round(t_im.size[0]))
            th = int(round(t_im.size[1]))
            conf = float(r.get("confidence", 0) or 0)
            candidates.append({
                "x": int(tx - tw // 2), "y": int(ty - th // 2),
                "w": tw, "h": th, "target_offset_x": 0,
                "confidence": conf, "via": "ddddocr_simple" if simple else "ddddocr_edge",
            })
    except Exception:
        pass

    if not candidates:
        return {"ok": False, "error": "滑块匹配失败：没有可用结果"}

    for c in candidates:
        val = c.get("confidence", 0)
        if val != val or val in (float("inf"), float("-inf")):
            c["confidence"] = 0.0
    best = max(candidates, key=lambda c: c.get("confidence", 0))
    cx = best["x"] + best["w"] / 2.0
    cy = best["y"] + best["h"] / 2.0
    return {
        "ok": True, "x": best["x"], "y": best["y"], "w": best["w"], "h": best["h"],
        "center_x": round(cx, 1), "center_y": round(cy, 1),
        "target_offset_x": best.get("target_offset_x", 0),
        "confidence": round(best.get("confidence", 0), 4),
        "via": best.get("via", ""),
        "candidates": [
            {"x": c["x"], "center_x": round(c["x"] + c["w"] / 2.0, 1),
             "confidence": round(c.get("confidence", 0), 4), "via": c.get("via", "")}
            for c in candidates
        ],
    }


_PROMPT_STOP = set("请依次点击按顺序中的文字图标下方图片验证码完成拖动滑块向右填充拼图图中选出所有正确结果：:，,。.、!！?？()（）【】[] ")


def _extract_prompt_chars(text):
    """从提示语中提取需要点击的目标文字（去重保序，去掉常见指令词）。"""
    if not text:
        return []
    s = str(text)
    # 常见格式："请依次点击：王 小 明" / "请点击文字：张三" / "请选出：A B C"
    m = re.search(r"(?:点击|选出|选择|依次为|顺序为|文字|内容)[：:\s]*([^\n]{1,40})", s)
    seg = m.group(1) if m else s
    seg = re.sub(r"(点击|验证|完成|进行|下方|图中|图片|图标|文字|顺序|依次|按|请|的|正确|结果|拖动|滑块|填充|拼图|向右)", " ", seg)
    chars = []
    for ch in seg:
        if ch in _PROMPT_STOP or not ch.strip():
            continue
        if re.match(r"[0-9A-Za-z一-鿿]", ch):
            if ch not in chars:
                chars.append(ch)
    return chars


def _click_select(cmd):
    import numpy as np
    from PIL import Image

    img_data = _b64img(cmd.get("img"))
    if not img_data:
        return {"ok": False, "error": "缺少图片"}
    prompt_chars = cmd.get("chars")
    if not prompt_chars:
        prompt_chars = _extract_prompt_chars(cmd.get("text"))
    else:
        prompt_chars = list(prompt_chars)

    try:
        det = _get_det()
        boxes = det.detection(img_data)
    except Exception:
        boxes = []
    if not boxes:
        # 没检测到文字（可能是纯图形点选）
        return {"ok": False, "error": "未检测到图中文字", "points": [], "boxes": [], "all": []}

    ocr = _get_ocr()
    im = Image.open(io.BytesIO(img_data)).convert("RGB")
    W, H = im.size
    items = []
    for box in boxes:
        x1, y1, x2, y2 = [int(v) for v in box[:4]]
        x1, y1 = max(0, x1), max(0, y1)
        x2, y2 = min(W, x2), min(H, y2)
        if x2 - x1 < 2 or y2 - y1 < 2:
            continue
        pad = 2
        crop = im.crop((max(0, x1 - pad), max(0, y1 - pad), min(W, x2 + pad), min(H, y2 + pad)))
        buf = io.BytesIO()
        crop.save(buf, "PNG")
        txt = _classify_crop(ocr, buf.getvalue())
        txt = re.sub(r"[^0-9A-Za-z一-鿿]", "", txt or "")
        items.append({
            "box": [x1, y1, x2, y2], "text": txt,
            "cx": (x1 + x2) / 2.0, "cy": (y1 + y2) / 2.0,
        })
    items.sort(key=lambda it: it["cx"])

    points, hits, unmatched = [], [], []
    used = [False] * len(items)
    for ch in prompt_chars:
        best_i = -1
        for i, it in enumerate(items):
            if used[i] or not it["text"]:
                continue
            if ch in it["text"]:
                best_i = i
                break
        if best_i < 0:
            for i, it in enumerate(items):
                if used[i] or not it["text"]:
                    continue
                if it["text"] in ch or (len(it["text"]) == 1 and it["text"] == ch):
                    best_i = i
                    break
        if best_i >= 0:
            used[best_i] = True
            it = items[best_i]
            points.append([round(it["cx"], 1), round(it["cy"], 1)])
            hits.append(ch)
        else:
            unmatched.append(ch)
    ok = bool(points) and (len(points) >= min(len(prompt_chars), 2) or not prompt_chars)
    return {
        "ok": ok, "points": points, "chars": hits, "unmatched": unmatched,
        "prompt_chars": prompt_chars,
        "boxes": [it["box"] for it in items],
        "all": [{"text": it["text"], "box": it["box"], "cx": it["cx"], "cy": it["cy"]} for it in items],
        "size": [W, H],
    }


def handle(cmd):
    op = cmd.get("op") or "classify"
    if op == "classify":
        data = _b64img(cmd.get("img"))
        raw = _get_ocr().classification(data) or ""
        pre = _get_ocr().classification(_preprocess(data)) or ""
        return {"raw": raw, "pre": pre}
    if op == "slide_match":
        return _slide_match(cmd)
    if op == "click_select":
        return _click_select(cmd)
    return {"error": "未知操作: %s" % op}


def main():
    try:
        import ddddocr  # noqa: F401
    except Exception as e:
        sys.stderr.write("ddddocr 不可用: %s\n" % e)
        return 1
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            if line.startswith("{"):
                cmd = json.loads(line)
                result = handle(cmd)
            else:
                data = base64.b64decode(line)
                ocr = _get_ocr()
                result = {"raw": ocr.classification(data), "pre": ocr.classification(_preprocess(data))}
            print(json.dumps(result, ensure_ascii=False), flush=True)
        except Exception as e:
            print(json.dumps({"error": str(e)}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
