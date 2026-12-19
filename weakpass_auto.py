#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
批量弱口令自动测试（浏览器自动版）
测试账号: admin
测试密码: admin123, 123456

功能:
  - 粘贴/文件/命令行传入域名，自动打开页面寻找登录入口（含 hash 路由、常见登录路径、登录链接/按钮）
  - 自动校验并定位用户名框和密码框（可见、可编辑、类型、标签/占位符/name/autocomplete 打分）
  - 自动填写并回读校验输入值
  - 自动点击登录按钮/回车提交
  - 自动捕获登录接口（URL、方法、字段、Content-Type、响应）并写入 JSON
  - 自动识别验证码并在当前页面内完成校验（不打开额外窗口）：
      * 图形字符/算术验证码：调用同目录 captcha_ocr.py（ddddocr 常驻子进程）识别，
        自动填入输入框并提交；验证码被服务端判定错误时自动换图重试
      * 滑块拼图：ddddocr 定位缺口后，在当前页面内用鼠标轨迹拖动滑块
      * 文字点选：ddddocr 检测文字位置后，按提示顺序在当前页面内依次点击
      * 单击验证（“点击完成验证”）：在当前页面内自动点击
      * 无论验证码在登录页加载时就有，还是提交后才出现，都会先走自动识别
  - 仅当验证码自动识别失败（如旋转类验证码、未接入打码平台的强风控组件）或使用
    --no-auto-captcha 关闭自动识别时，才回退到人工流程并输出 [需要验证码]：
      * 结果中输出“验证码类型”（如旋转验证码/滑块拼图/文字点选/图形字符/极验/易盾/腾讯云/顶象等）
        以及“无法自动校验原因”（为什么自动识别没通过），同时写入 CSV 的 captcha_type / captcha_fail_reason 列
      * 页面加载时就识别失败：自动打开可见浏览器窗口并填入账号密码，供手动输入验证码后登录
      * 提交后才出现且自动识别失败：自动启动一个可见浏览器窗口，填好账号密码并提交，
        停留在验证码界面等待手动输入验证码（独立窗口，不阻塞其他域名）
  - 输出 有漏洞 / 无漏洞 / 需要验证码 / 无法判断 结果和 CSV

依赖:
  pip install playwright
  使用系统已安装的 Edge/Chrome（默认自动尝试 msedge -> chrome），无需 playwright install 下载浏览器。

仅用于你拥有或已获得明确授权的目标。每个域名只测试 2 个密码。

用法:
  python weakpass_auto.py example.com
  python weakpass_auto.py --file domains.txt     # 将 domains.example.txt 复制为 domains.txt，把 example.* 换成自己的测试目标
  python weakpass_auto.py --headed example.com        # 显示测试单个域名测试浏览器过程
  python weakpass_auto.py --threads 3 --file domains.txt  # 并发域名
  python weakpass_auto.py --no-auto-captcha --file domains.txt   # 关闭验证码自动识别，全部走人工流程
"""

import argparse
import base64
import csv
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib import parse
from urllib.parse import urljoin, urlsplit

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

USERNAME = "admin"
PASSWORDS = ["admin123", "123456"]

FAIL_KEYWORDS = [
    "密码错误", "用户名或密码错误", "账号或密码错误", "登录失败", "登录名或密码错误",
    "认证失败", "密码不正确", "用户名不存在", "账号不存在", "验证码错误", "验证码不正确",
    "请填写验证码", "请拖动滑块", "账号已锁定", "账户已锁定", "账号被锁定",
    "incorrect password", "invalid password", "invalid credentials", "wrong password",
    "bad credentials", "login failed", "authentication failed", "invalid username",
    "captcha", "too many attempts", "account locked",
]
STRONG_SUCCESS = ["退出登录", "退出", "注销", "logout", "sign out", "signout"]
WEAK_SUCCESS = ["个人中心", "用户中心", "工作台", "控制台", "dashboard", "my account", "个人空间"]
CAPTCHA_REQUIRE_RE = re.compile(
    r"(验证码错误|验证码不正确|验证码不能为空|请输入验证码|请填写验证码|请完成.{0,8}验证|"
    r"请拖动滑块|拖动滑块|人机验证|安全验证|点击进行验证|captcha|verify you are human|"
    r"are you a robot|确认.{0,6}真人|滑块验证|行为验证)",
    re.I,
)
TOKEN_KEYS = {
    "token", "access_token", "accessToken", "jwt", "sessionid", "session_id",
    "authtoken", "authorization", "access-token", "x-token", "user-token",
}

LOGIN_LINK_RE = re.compile(r"(login|sign-?in|sign_?in|passport|auth|登录|登陆|登入)", re.I)
LOGIN_LINK_BAD_RE = re.compile(r"(logout|sign-?out|exit|注册|register|signup|sign-up|forgot|忘记|找回|重置)", re.I)
LOGIN_PATH_RE = re.compile(r"(login|sign-?in|sign_?in|登录|登陆)", re.I)
STATIC_EXT_RE = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|webp|mp4)(?:$|\?)", re.I)

COMMON_LOGIN_PATHS = [
    "/login", "/#/login", "/#/passport/login", "/admin/login", "/admin", "/user/login",
    "/#/user/login", "/signin", "/sign-in", "/#/signin", "/#/sign-in", "/auth/login",
    "/#/auth/login", "/manage/login", "/system/login", "/member/login", "/account/login",
    "/#/account/login", "/admin/#/login", "/manage/#/login",
]

# ---------------------------------------------------------------------------
# Browser JS
# ---------------------------------------------------------------------------

DETECT_FIELDS_JS = r"""
() => {
  const visible = (el) => {
    if (!el) return false;
    if (el.disabled) return false;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  const all = [];
  const visit = (node) => {
    if (!node || node.nodeType !== 1) return;
    all.push(node);
    if (node.shadowRoot) {
      for (const c of node.shadowRoot.children) visit(c);
    }
    for (const c of node.children) visit(c);
  };
  visit(document.documentElement);
  for (const el of all) {
    if (el.removeAttribute) {
      el.removeAttribute('data-dsh-user');
      el.removeAttribute('data-dsh-pass');
      el.removeAttribute('data-dsh-submit');
    }
  }
  const attr = (el, n) => (el && el.getAttribute ? (el.getAttribute(n) || '') : '');
  const labelOf = (el) => {
    let text = '';
    if (!el) return text;
    if (el.id) {
      try {
        const sel = 'label[for="' + (window.CSS && CSS.escape ? CSS.escape(el.id) : el.id) + '"]';
        const lf = document.querySelector(sel);
        if (lf) text += ' ' + (lf.innerText || '');
      } catch (e) {}
    }
    try {
      const lp = el.closest ? el.closest('label') : null;
      if (lp) text += ' ' + (lp.innerText || '');
    } catch (e) {}
    return text;
  };
  const infoText = (el) => [
    attr(el, 'name'), attr(el, 'id'), attr(el, 'placeholder'), attr(el, 'autocomplete'),
    attr(el, 'aria-label'), attr(el, 'data-placeholder'), attr(el, 'data-testid'), labelOf(el)
  ].join(' ');
  const USER_HINT = /(user(name)?|user[_-]?id|account|login[_-]?name|loginname|email|phone|mobile|tel|工号|账号|帐号|用户名|登录名|手机|邮箱)/i;
  const PASS_HINT = /(pass(word)?|pwd|passcode|密码)/i;
  const BAD_USER = /(captcha|verify|verification|sms|otp|search|keyword|query|搜索|验证码|短信)/i;
  const BAD_PASS = /(captcha|verify|verification|sms|otp|搜索|搜索)/i;
  const inputs = all.filter(e => e.tagName === 'INPUT');
  const candidates = [];

  for (const p of inputs) {
    const ptype = (attr(p, 'type') || 'text').toLowerCase();
    const pinfo = infoText(p);
    const pwdType = ptype === 'password';
    const pwdHint = PASS_HINT.test(pinfo);
    if (!pwdType && !pwdHint) continue;
    if (!visible(p) || p.readOnly) continue;
    let pScore = 0;
    if (pwdType) pScore += 20;
    if (pwdHint) pScore += 10;
    if ((attr(p, 'autocomplete') || '').toLowerCase().indexOf('current-password') >= 0) pScore += 5;

    const form = p.form || (p.closest ? p.closest('form') : null);
    let container = form;
    if (!container && p.closest) {
      container = p.closest('[class*="login" i], [id*="login" i], [class*="signin" i], [id*="signin" i], [class*="passport" i], [class*="auth" i]');
    }
    if (!container) container = p.parentElement;
    let containerText = '';
    try { containerText = container ? (container.innerText || '') : ''; } catch (e) {}
    if (/登录|登陆|login|sign in|signin/i.test(containerText) && !/注册|register/i.test(containerText.slice(0, 300))) pScore += 8;

    let bestUser = null;
    let bestUserScore = -1000;
    let userCount = 0;
    for (const u of inputs) {
      if (u === p) continue;
      if (!visible(u) || u.readOnly) continue;
      const utype = (attr(u, 'type') || 'text').toLowerCase();
      if (!['text', 'email', 'tel', 'search', 'number', ''].includes(utype)) continue;
      const uinfo = infoText(u);
      if (BAD_USER.test(uinfo)) continue;
      const uform = u.form || (u.closest ? u.closest('form') : null);
      if (form && uform !== form) continue;
      const before = !!(u.compareDocumentPosition(p) & Node.DOCUMENT_POSITION_FOLLOWING);
      const inContainer = !!(container && container.contains && container.contains(u));
      if (!form && !inContainer && !before) continue;
      const uAuto = (attr(u, 'autocomplete') || '').toLowerCase();
      let us = 0;
      const uHinted = USER_HINT.test(uinfo);
      if (uHinted) us += 12;
      if (uAuto === 'username') us += 15;
      if (utype === 'email') us += 5;
      if (form && uform === form) us += 4;
      if (before) us += 3; else us -= 6;
      if (inContainer) us += 2;
      if (!uHinted && uAuto !== 'username') us -= 6;
      userCount += 1;
      if (us > bestUserScore) { bestUserScore = us; bestUser = u; }
    }
    if (!bestUser) continue;
    candidates.push({
      p: p, u: bestUser, pScore: pScore, uScore: bestUserScore,
      pinfo: pinfo.slice(0, 160), uinfo: infoText(bestUser).slice(0, 160)
    });
  }

  if (!candidates.length) {
    let anyPwd = false;
    for (const e of inputs) {
      const t = (attr(e, 'type') || 'text').toLowerCase();
      if (visible(e) && (t === 'password' || PASS_HINT.test(infoText(e)))) anyPwd = true;
    }
    return {
      ok: false, passFound: anyPwd,
      reason: anyPwd ? '找到密码框但未找到可校验的用户名框' : '页面未找到可见密码框'
    };
  }

  candidates.sort((a, b) => (b.pScore + b.uScore) - (a.pScore + a.uScore));
  const best = candidates[0];
  if (best.pScore < 18) return { ok: false, passFound: false, reason: '密码框特征不足，已跳过' };
  if (best.uScore < 5) return { ok: false, passFound: true, reason: '用户名框特征不足，已跳过' };
  best.u.setAttribute('data-dsh-user', '1');
  best.p.setAttribute('data-dsh-pass', '1');
  return {
    ok: true, passFound: true,
    pairScore: best.pScore + best.uScore,
    user: {
      type: attr(best.u, 'type') || 'text', name: attr(best.u, 'name'),
      placeholder: attr(best.u, 'placeholder'), score: best.uScore
    },
    pass: {
      type: attr(best.p, 'type') || 'text', name: attr(best.p, 'name'),
      placeholder: attr(best.p, 'placeholder'), score: best.pScore
    }
  };
}
"""

MARK_SUBMIT_JS = r"""
() => {
  const visible = (el) => {
    if (!el) return false;
    if (el.disabled) return false;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  const all = [];
  const visit = (node) => {
    if (!node || node.nodeType !== 1) return;
    all.push(node);
    if (node.shadowRoot) for (const c of node.shadowRoot.children) visit(c);
    for (const c of node.children) visit(c);
  };
  visit(document.documentElement);
  const attr = (el, n) => (el && el.getAttribute ? (el.getAttribute(n) || '') : '');
  for (const el of all) if (el.removeAttribute) el.removeAttribute('data-dsh-submit');
  let pwd = null;
  for (const el of all) {
    if (el.getAttribute && el.getAttribute('data-dsh-pass') === '1') { pwd = el; break; }
  }
  const form = pwd ? (pwd.form || (pwd.closest ? pwd.closest('form') : null)) : null;
  const BAD = /注册|register|忘记|重置|退出|注销|取消|关闭|返回|forgot|reset|cancel|close|back|logout|sign out/i;
  const LOGIN_TEXT = /^(登录|登陆|登\s*录|立即登录|登录系统|提交|确定|sign\s*in|log\s*in|login|submit)$/i;
  const LOGIN_PART = /登录|登陆|sign\s*in|log\s*in|login/i;
  let best = null, bestScore = -1000;
  for (const el of all) {
    if (!['BUTTON', 'INPUT', 'A', 'DIV', 'SPAN'].includes(el.tagName)) continue;
    const itype = (attr(el, 'type') || '').toLowerCase();
    if (el.tagName === 'INPUT' && ['checkbox', 'radio', 'hidden', 'text', 'password', 'file', 'email', 'tel'].includes(itype)) continue;
    let text = (el.innerText || el.value || attr(el, 'aria-label') || '').trim();
    if (text.length > 40) continue;
    if (!visible(el)) continue;
    if (BAD.test(text)) continue;
    let score = 0;
    if (el.tagName === 'BUTTON') score += 4;
    if (el.tagName === 'INPUT' && (itype === 'submit' || itype === 'button')) score += 5;
    if ((attr(el, 'role') || '').toLowerCase() === 'button') score += 2;
    if (form && form.contains && form.contains(el)) score += 8;
    if (/login|submit|signin|sign-?in|btn-primary/i.test(attr(el, 'class') || '')) score += 3;
    if (LOGIN_TEXT.test(text)) score += 12;
    else if (LOGIN_PART.test(text)) score += 8;
    else if (itype === 'submit') score += 6;
    else continue;
    if (score > bestScore) { bestScore = score; best = el; }
  }
  if (best) {
    best.setAttribute('data-dsh-submit', '1');
    return { ok: true, text: ((best.innerText || best.value || '') + '').slice(0, 40), score: bestScore };
  }
  return { ok: false };
}
"""

MARK_ENTRY_JS = r"""
() => {
  const visible = (el) => {
    if (!el) return false;
    if (el.disabled) return false;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  const all = [];
  const visit = (node) => {
    if (!node || node.nodeType !== 1) return;
    all.push(node);
    if (node.shadowRoot) for (const c of node.shadowRoot.children) visit(c);
    for (const c of node.children) visit(c);
  };
  visit(document.documentElement);
  const attr = (el, n) => (el && el.getAttribute ? (el.getAttribute(n) || '') : '');
  for (const el of all) if (el.removeAttribute) el.removeAttribute('data-dsh-entry');
  const EXACT = /^(登录|登陆|登\s*录|sign\s*in|log\s*in|login)$/i;
  const BAD = /退出|注销|注册|register|sign\s*up|admin|管理后台/i;
  let best = null, bestScore = -1000;
  for (const el of all) {
    if (!['A', 'BUTTON', 'INPUT', 'DIV', 'SPAN'].includes(el.tagName)) continue;
    const itype = (attr(el, 'type') || '').toLowerCase();
    if (el.tagName === 'INPUT' && ['checkbox', 'radio', 'hidden', 'text', 'password', 'file', 'submit', 'button'].includes(itype)) continue;
    let text = (el.innerText || el.value || attr(el, 'aria-label') || '').trim();
    if (text.length > 20) continue;
    if (!visible(el)) continue;
    if (BAD.test(text)) continue;
    let score = 0;
    if (EXACT.test(text)) score += 12; else if (LOGIN_LINK_RE_TEST(text)) score += 4; else continue;
    if (el.tagName === 'A') score += 3;
    if (el.tagName === 'BUTTON') score += 4;
    const href = attr(el, 'href');
    if (href && /login|sign-?in|passport/i.test(href)) score += 5;
    if (score > bestScore) { bestScore = score; best = el; }
  }
  if (best) { best.setAttribute('data-dsh-entry', '1'); return true; }
  return false;
  function LOGIN_LINK_RE_TEST(t) { return /登录|登陆|sign\s*in|log\s*in|login/i.test(t); }
}
"""

ANCHORS_JS = r"""
() => {
  const out = [];
  for (const a of document.querySelectorAll('a[href]')) {
    try {
      const text = ((a.innerText || a.getAttribute('aria-label') || a.getAttribute('title') || '') + '').trim();
      out.push([a.href, text.slice(0, 80)]);
    } catch (e) {}
  }
  return out;
}
"""

GET_STATE_JS = r"""
() => {
  const out = { url: location.href, title: document.title || '', text: '', storageTokens: [], storageKeys: [], hasVisiblePassword: false };
  try { out.text = ((document.body && document.body.innerText) || '').slice(0, 60000); } catch (e) {}
  try {
    for (const p of document.querySelectorAll('input[type="password"]')) {
      const s = getComputedStyle(p);
      const r = p.getBoundingClientRect();
      if (s.display !== 'none' && s.visibility !== 'hidden' && parseFloat(s.opacity || '1') !== 0 && r.width >= 2 && r.height >= 2) {
        out.hasVisiblePassword = true;
        break;
      }
    }
  } catch (e) {}
  for (const pair of [['local', window.localStorage], ['session', window.sessionStorage]]) {
    try {
      const nm = pair[0], store = pair[1];
      for (let i = 0; i < store.length; i++) {
        const k = store.key(i);
        const v = store.getItem(k) || '';
        out.storageKeys.push(nm + ':' + k);
        if (/token|jwt|auth|session|access|user/i.test(k) && v && v.length > 2) out.storageTokens.push(nm + ':' + k);
      }
    } catch (e) {}
  }
  return out;
}
"""

DETECT_CAPTCHA_JS = r"""
(nearPassword) => {
  const visible = (el) => {
    if (!el) return false;
    if (el.disabled) return false;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  const all = [];
  const visit = (node) => {
    if (!node || node.nodeType !== 1) return;
    all.push(node);
    if (node.shadowRoot) for (const c of node.shadowRoot.children) visit(c);
    for (const c of node.children) visit(c);
  };
  visit(document.documentElement);
  const attr = (el, n) => (el && el.getAttribute ? (el.getAttribute(n) || '') : '');
  let pwd = null;
  try {
    for (const el of all) {
      if (el.getAttribute && el.getAttribute('data-dsh-pass') === '1') { pwd = el; break; }
    }
  } catch (e) {}
  let pForm = null;
  try { pForm = pwd ? (pwd.form || (pwd.closest ? pwd.closest('form') : null)) : null; } catch (e) {}
  const pRect = pwd ? pwd.getBoundingClientRect() : null;
  const hasPwdRect = pRect && pRect.width > 0 && pRect.height > 0;
  const near = (el) => {
    if (!nearPassword || !hasPwdRect) return true;
    try {
      if (pForm && pForm.contains(el)) return true;
      const r = el.getBoundingClientRect();
      const dy = Math.abs((r.top + r.bottom) / 2 - (pRect.top + pRect.bottom) / 2);
      const dx = Math.abs((r.left + r.right) / 2 - (pRect.left + pRect.right) / 2);
      return dy <= 500 && dx <= 750;
    } catch (e) { return true; }
  };
  const hints = [];
  const add = (h) => { if (h && hints.indexOf(h) < 0) hints.push(h); };
  const INPUT_RE = /(captcha|verify.?code|verification.?code|验证码|图形验证码|校验码|动态码|短信验证码|vcode|imgcode|kaptcha|checkcode|randcode|validate.?code|smscode|sms.?code|geetest|yidun|turnstile|hcaptcha|recaptcha)/i;
  const IMG_RE = /(captcha|验证码|校验码|checkcode|randcode|validate.?code|vcode|imgcode|kaptcha|verify.?code)/i;
  const FRAME_RE = /(recaptcha|hcaptcha|turnstile|geetest|yidun|challenge|captcha|slider.?verify|verify.?slider|nc-container|nc_wrapper|ali.?verify|tencent.?captcha)/i;
  const WIDGET_RE = /(geetest|yidun|nc-container|nc_wrapper|captcha|verify.?slider|slider.?verify|turnstile|hcaptcha|recaptcha|tencent.?captcha|ali.?verify|baxia|slider.?captcha|verifybox|verify.?box|challenge.?container)/i;
  const TEXT_RE = /(请完成.{0,8}验证|请拖动滑块|拖动滑块完成|人机验证|安全验证|点击进行验证|请输入验证码|请填写验证码|验证码错误|验证码不正确|captcha|verify you are human|are you a robot|确认.{0,6}真人)/i;
  for (const el of all) {
    if (!el.tagName) continue;
    if (['SCRIPT', 'STYLE', 'NOSCRIPT'].includes(el.tagName)) continue;
    if (!visible(el)) continue;
    if (!near(el)) continue;
    const tag = el.tagName;
    const attrs = [
      attr(el, 'name'), attr(el, 'id'), attr(el, 'placeholder'), attr(el, 'aria-label'),
      attr(el, 'autocomplete'), attr(el, 'alt'), attr(el, 'title'), attr(el, 'src'), attr(el, 'class')
    ].join(' ');
    if (tag === 'INPUT') {
      const t = (attr(el, 'type') || 'text').toLowerCase();
      if (['hidden', 'checkbox', 'radio', 'submit', 'button', 'password', 'file'].includes(t)) continue;
      if (INPUT_RE.test(attrs)) add('验证码输入框');
    } else if (tag === 'IMG') {
      if (IMG_RE.test(attrs)) add('验证码图片');
    } else if (tag === 'IFRAME') {
      if (FRAME_RE.test(attrs)) add('验证码/人机验证组件');
    } else if (WIDGET_RE.test(attrs)) {
      add('验证码组件');
    }
    let t = '';
    try { t = (el.innerText || '').trim(); } catch (e) {}
    if (t && t.length <= 60 && !el.querySelector('input,button,a,select,textarea') && TEXT_RE.test(t)) {
      add('验证码提示: ' + t.replace(/\s+/g, ' ').slice(0, 30));
    }
    if (hints.length >= 6) break;
  }
  return { found: hints.length > 0, hints: hints.slice(0, 6) };
}
"""

CAPTCHA_TARGET_JS = r"""
(nearPassword) => {
  const visible = (el) => {
    if (!el) return false;
    if (el.disabled) return false;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  const all = [];
  const visit = (node) => {
    if (!node || node.nodeType !== 1) return;
    all.push(node);
    if (node.shadowRoot) for (const c of node.shadowRoot.children) visit(c);
    for (const c of node.children) visit(c);
  };
  visit(document.documentElement);
  const attr = (el, n) => (el && el.getAttribute ? (el.getAttribute(n) || '') : '');
  for (const el of all) {
    if (!el.removeAttribute) continue;
    el.removeAttribute('data-dsh-captcha-input');
    el.removeAttribute('data-dsh-captcha-img');
  }
  const INPUT_RE = /(captcha|verify.?code|verification.?code|验证码|图形验证码|校验码|动态码|短信验证码|vcode|imgcode|kaptcha|checkcode|randcode|validate.?code|smscode|sms.?code)/i;
  const IMG_RE = /(captcha|验证码|校验码|checkcode|randcode|validate.?code|vcode|imgcode|kaptcha|verify.?code)/i;
  let pwd = null;
  try {
    for (const el of all) {
      if (el.getAttribute && el.getAttribute('data-dsh-pass') === '1') { pwd = el; break; }
    }
  } catch (e) {}
  const pRect = pwd ? pwd.getBoundingClientRect() : null;
  const centerDist = (el) => {
    if (!pRect) return 0;
    const r = el.getBoundingClientRect();
    const dx = (r.left + r.right) / 2 - (pRect.left + pRect.right) / 2;
    const dy = (r.top + r.bottom) / 2 - (pRect.top + pRect.bottom) / 2;
    return Math.sqrt(dx * dx + dy * dy);
  };
  let input = null, inputDist = 1e9;
  for (const el of all) {
    if (el.tagName !== 'INPUT' || !visible(el)) continue;
    const t = (attr(el, 'type') || 'text').toLowerCase();
    if (['hidden', 'checkbox', 'radio', 'submit', 'button', 'password', 'file'].includes(t)) continue;
    const attrs = [attr(el, 'name'), attr(el, 'id'), attr(el, 'placeholder'), attr(el, 'aria-label'), attr(el, 'class')].join(' ');
    if (!INPUT_RE.test(attrs)) continue;
    const d = centerDist(el);
    if (!nearPassword || d <= 600) {
      if (d < inputDist) { inputDist = d; input = el; }
    }
  }
  if (!input) return { ok: false, reason: '未定位到验证码输入框' };
  let img = null, imgScore = 1e9;
  for (const el of all) {
    if (el.tagName !== 'IMG' || !visible(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 30 || r.height < 14) continue;
    const own = [attr(el, 'src'), attr(el, 'alt'), attr(el, 'title'), attr(el, 'class'), attr(el, 'id')].join(' ');
    let par = '';
    if (el.parentElement) par = [attr(el.parentElement, 'class'), attr(el.parentElement, 'id')].join(' ');
    const nameHit = IMG_RE.test(own) || IMG_RE.test(par);
    const dataImg = /^data:image\//i.test(attr(el, 'src'));
    const d = centerDist(el);
    if (!nameHit && !(dataImg && d <= 400)) continue;
    const score = d - (nameHit ? 300 : 0);
    if (score < imgScore) { imgScore = score; img = el; }
  }
  if (!img) return { ok: false, reason: '未定位到验证码图片' };
  input.setAttribute('data-dsh-captcha-input', '1');
  img.setAttribute('data-dsh-captcha-img', '1');
  return { ok: true, inputPlaceholder: attr(input, 'placeholder') || attr(input, 'name') || '', imgSrc: attr(img, 'src').slice(0, 120) };
}
"""

SET_VALUE_JS = r"""
(el, value) => {
  const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const desc = Object.getOwnPropertyDescriptor(proto, 'value');
  if (desc && desc.set) desc.set.call(el, value); else el.value = value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  el.dispatchEvent(new Event('blur', { bubbles: true }));
}
"""

# 交互式验证码（滑块/点选/单击）定位标记：在页面内给目标元素打上 data-dsh-w-* 属性，
# 由 Playwright 用 page.mouse 直接在该页面内操作，不打开任何新窗口。
WIDGET_SLIDER_JS = r"""
() => {
  const visible = (el) => {
    if (!el) return false;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  const attr = (el, n) => (el && el.getAttribute ? (el.getAttribute(n) || '') : '');
  const all = [];
  const visit = (node) => {
    if (!node || node.nodeType !== 1) return;
    all.push(node);
    if (node.shadowRoot) for (const c of node.shadowRoot.children) visit(c);
    for (const c of node.children) visit(c);
  };
  visit(document.documentElement);
  const MARK = ['data-dsh-w-handle', 'data-dsh-w-bg', 'data-dsh-w-piece', 'data-dsh-w-track', 'data-dsh-w-clickimg', 'data-dsh-w-oneclick'];
  for (const el of all) if (el.removeAttribute) for (const m of MARK) el.removeAttribute(m);

  const rect = (el) => { const r = el.getBoundingClientRect(); return { left: r.left, top: r.top, width: r.width, height: r.height, right: r.right, bottom: r.bottom }; };

  // ---------- 1) 单击验证（如易盾“点击完成验证”） ----------
  for (const el of all) {
    if (!visible(el)) continue;
    if (!['DIV', 'SPAN', 'BUTTON', 'A'].includes(el.tagName)) continue;
    let t = '';
    try { t = (el.innerText || '').trim(); } catch (e) {}
    if (t && t.length <= 12 && /^(点击完成验证|点击进行验证|点击按钮进行验证|点击开始验证|点击验证|立即点击验证)$/.test(t) && !el.querySelector('input')) {
      el.setAttribute('data-dsh-w-oneclick', '1');
    }
  }

  // ---------- 2) 滑块验证 ----------
  const CTX_RE = /(captcha|verify|yidun|geetest|nc_|tcaptcha|dx_|slide|drag|jigsaw|puzzle|rotate|tianai)/i;
  const HANDLE_RE = /(yidun_slider(?!__)|geetest_slider_button|geetest_btn_slider|nc_1_n1z|btn_slide|tcaptcha_drag_thumb|drag[-_]?(btn|handle|block|thumb)|slider?[-_]?(btn|handle|block|thumb|knob|indicator|button)|jigsaw[-_]?(btn|handle|thumb)|dx_captcha_[a-z0-9_]*(slider|knob|slide_btn|drag)|verify[-_]?(btn|handle|slider))/i;
  const inCtx = (el) => {
    let p = el.parentElement;
    for (let i = 0; p && i < 7; i++, p = p.parentElement) {
      if (CTX_RE.test(attr(p, 'class') + ' ' + attr(p, 'id'))) return p;
    }
    return null;
  };
  let handle = null, handleScore = -1;
  for (const el of all) {
    if (!visible(el)) continue;
    if (['HTML', 'BODY', 'INPUT', 'TEXTAREA', 'FORM', 'IMG'].includes(el.tagName)) continue;
    const cls = (attr(el, 'class') + ' ' + attr(el, 'id')).trim();
    if (!cls || !HANDLE_RE.test(cls)) continue;
    if (/__icon|_icon\b|svg|canvas/i.test(cls)) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8 || r.width > 150 || r.height > 150) continue;
    let sc = 10;
    if (/yidun_slider|geetest_slider_button|nc_1_n1z|tcaptcha_drag_thumb/i.test(cls)) sc += 20;
    if (inCtx(el)) sc += 5;
    if (r.width >= 24 && r.height >= 24) sc += 3;
    if (sc > handleScore) { handleScore = sc; handle = el; }
  }
  if (!handle) return { ok: false };
  let container = inCtx(handle) || handle.parentElement;
  for (let i = 0; container && i < 6; i++) {
    const cr = container.getBoundingClientRect();
    if (cr.width >= 150 && cr.height >= 60) break;
    container = container.parentElement;
  }
  if (!container) container = handle.parentElement || document.body;
  const scope = [container].concat(Array.from(container.querySelectorAll('*')));
  var bg = null, bgScore = -1, piece = null, pieceScore = -1, svgUse = null;
  for (const el of scope) {
    if (!visible(el) || el === handle || (el.contains && el.contains(handle))) continue;
    const tag = el.tagName;
    const s = getComputedStyle(el);
    const bgImg = s.backgroundImage || '';
    const isVisual = (tag === 'IMG' || tag === 'CANVAS' || tag === 'SVG' || tag === 'svg' || /url\(/i.test(bgImg));
    if (!isVisual) continue;
    const r = el.getBoundingClientRect();
    const names = [attr(el, 'class'), attr(el, 'id'), attr(el, 'src'), attr(el, 'alt'), attr(el, 'title')].join(' ');
    const pieceName = /(jigsaw|piece|slice|puzzle|block|cut|template|slider[_-]?img|slideimg|slide[-_]?img|verify[-_]?img)/i.test(names);
    const bgName = /(bg|background|back|bgimg|canvas_bg|bg[-_]?img|puzzle[-_]?bg|cut[-_]?bg|verify[-_]?bg)/i.test(names);
    if (r.width >= 150 && r.height >= 70) {
      let sc = Math.min(r.width * r.height / 1000, 80) + (bgName ? 50 : 0) - (pieceName ? 40 : 0);
      if (sc > bgScore) { bgScore = sc; bg = el; }
    }
  }
  const bgRect = bg ? rect(bg) : null;
  if (bg) {
    for (const el of scope) {
      if (!visible(el) || el === handle || el === bg || (el.contains && el.contains(bg)) || (bg.contains && bg.contains(el))) continue;
      const tag = el.tagName;
      const s = getComputedStyle(el);
      const isVisual = (tag === 'IMG' || tag === 'CANVAS' || /url\(/i.test(s.backgroundImage || ''));
      if (!isVisual) continue;
      const r = el.getBoundingClientRect();
      const names = [attr(el, 'class'), attr(el, 'id'), attr(el, 'src'), attr(el, 'alt'), attr(el, 'title')].join(' ');
      const pieceName = /(jigsaw|piece|slice|puzzle|block|cut|template|slider[_-]?img|slideimg|slide[-_]?img|verify[-_]?img)/i.test(names);
      if (!pieceName && !(r.width <= 130 && r.height <= bgRect.height + 20 && r.width < bgRect.width * 0.55)) continue;
      let sc = (pieceName ? 60 : 0) + (r.width >= 20 && r.height >= 20 ? 10 : 0) - (names.length > 400 ? 5 : 0);
      if (sc > pieceScore) { pieceScore = sc; piece = el; }
    }
  }
  let track = null;
  let p = handle.parentElement;
  for (let i = 0; p && i < 6; i++, p = p.parentElement) {
    const pr = p.getBoundingClientRect();
    if (pr.width >= 140 && pr.height >= 20 && pr.height <= 100) { track = p; break; }
  }
  handle.setAttribute('data-dsh-w-handle', '1');
  if (bg) bg.setAttribute('data-dsh-w-bg', '1');
  if (piece) piece.setAttribute('data-dsh-w-piece', '1');
  if (track) track.setAttribute('data-dsh-w-track', '1');
  let text = '';
  try { text = (container.innerText || '').replace(/\s+/g, ' ').slice(0, 120); } catch (e) {}
  const imgSrc = (el) => {
    if (!el) return '';
    if (el.tagName === 'IMG') return attr(el, 'src');
    const m = /url\(["']?([^"')]+)["']?\)/i.exec(getComputedStyle(el).backgroundImage || '');
    return m ? m[1] : '';
  };
  return {
    ok: true, text: text,
    handle: rect(handle), track: track ? rect(track) : null,
    bg: bg ? rect(bg) : null, piece: piece ? rect(piece) : null,
    bgSrc: imgSrc(bg), pieceSrc: imgSrc(piece),
    handleTag: handle.tagName, handleClass: attr(handle, 'class'), bgTag: bg ? bg.tagName : '', pieceTag: piece ? piece.tagName : ''
  };
}
"""

WIDGET_CLICK_JS = r"""
() => {
  const visible = (el) => {
    if (!el) return false;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  const attr = (el, n) => (el && el.getAttribute ? (el.getAttribute(n) || '') : '');
  const all = [];
  const visit = (node) => {
    if (!node || node.nodeType !== 1) return;
    all.push(node);
    if (node.shadowRoot) for (const c of node.shadowRoot.children) visit(c);
    for (const c of node.children) visit(c);
  };
  visit(document.documentElement);
  for (const el of all) if (el.removeAttribute) { el.removeAttribute('data-dsh-w-clickimg'); el.removeAttribute('data-dsh-w-clicktext'); }
  const PROMPT_RE = /(依次点击|按顺序点击|顺序点击|请点击|点击文字|点击图标|点击下方|点选|选出|请依次|请按顺序|请选择)/;
  const CTX_RE = /(captcha|verify|yidun|geetest|tcaptcha|dx_|click|word|point|select|icon)/i;
  const rect = (el) => { const r = el.getBoundingClientRect(); return { left: r.left, top: r.top, width: r.width, height: r.height }; };
  let best = null, bestScore = -1, bestText = '';
  for (const el of all) {
    if (!visible(el)) continue;
    if (el.tagName !== 'IMG' && el.tagName !== 'CANVAS') continue;
    const r = el.getBoundingClientRect();
    if (r.width < 150 || r.height < 70) continue;
    // 向上找带提示语的验证码容器
    let p = el.parentElement, txt = '', ctx = null;
    for (let i = 0; p && i < 7; i++, p = p.parentElement) {
      let t = '';
      try { t = (p.innerText || '').replace(/\s+/g, ' '); } catch (e) {}
      if (t && t.length <= 160 && PROMPT_RE.test(t)) {
        txt = t;
        ctx = p;
        break;
      }
      if (t.length > 400) break;
    }
    if (!txt) continue;
    const names = [attr(el, 'class'), attr(el, 'id'), attr(el, 'src'), attr(el, 'alt')].join(' ') + ' ' + (ctx ? attr(ctx, 'class') + ' ' + attr(ctx, 'id') : '');
    let sc = Math.min(r.width * r.height / 1000, 80);
    if (CTX_RE.test(names)) sc += 30;
    if (/(点选|click|word|select)/i.test(names)) sc += 10;
    if (sc > bestScore) { bestScore = sc; best = el; bestText = txt; }
  }
  if (!best) return { ok: false };
  best.setAttribute('data-dsh-w-clickimg', '1');
  let src = '';
  if (best.tagName === 'IMG') src = attr(best, 'src');
  else {
    const m = /url\(["']?([^"')]+)["']?\)/i.exec(getComputedStyle(best).backgroundImage || '');
    if (m) src = m[1];
  }
  return { ok: true, text: bestText, rect: rect(best), src: src, tag: best.tagName };
}
"""

WIDGET_STATE_JS = r"""
() => {
  let text = '';
  try { text = ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 4000); } catch (e) {}
  const marks = [];
  for (const el of document.querySelectorAll('[class*="yidun"], [class*="geetest"], [class*="captcha"], [class*="verify"], [class*="tcaptcha"], [class*="dx_"]')) {
    const s = getComputedStyle(el);
    const r = el.getBoundingClientRect();
    if (s.display === 'none' || s.visibility === 'hidden' || r.width < 2 || r.height < 2) continue;
    const c = (el.getAttribute('class') || '');
    if (/success|succeed|verified|pass|ok|correct/i.test(c)) marks.push(c.slice(0, 60));
  }
  let sliderVisible = false, clickVisible = false;
  for (const sel of ['.yidun_slider', '.yidun_panel', '[data-dsh-w-handle="1"]', '[data-dsh-w-bg="1"]']) {
    for (const el of document.querySelectorAll(sel)) {
      const s = getComputedStyle(el);
      const r = el.getBoundingClientRect();
      if (s.display !== 'none' && s.visibility !== 'hidden' && r.width >= 2 && r.height >= 2) { sliderVisible = true; break; }
    }
  }
  if (document.querySelector('[data-dsh-w-clickimg="1"]')) clickVisible = true;
  return { text: text, marks: marks.slice(0, 6), sliderVisible: sliderVisible, clickVisible: clickVisible };
}
"""

# 验证码类型识别：扫描页面（含 iframe / shadow DOM）里的厂商特征（极验、易盾、腾讯云、
# 顶象、阿里云 nc、Turnstile、hCaptcha、reCAPTCHA、数美）与形态特征（滑块、点选、单击、
# 旋转、短信/邮箱、图形字符/算术），用于在“无法自动校验”时向结果中输出验证码类型。
CAPTCHA_TYPE_JS = r"""
() => {
  const out = { vendors: [], kinds: [], notes: [] };
  const add = (arr, v) => { if (v && arr.indexOf(v) < 0) arr.push(v); };
  const all = [];
  const visit = (node) => {
    if (!node || node.nodeType !== 1) return;
    all.push(node);
    if (node.shadowRoot) for (const c of node.shadowRoot.children) visit(c);
    for (const c of node.children) visit(c);
  };
  visit(document.documentElement);
  const attr = (el, n) => (el && el.getAttribute ? (el.getAttribute(n) || '') : '');
  const visible = (el) => {
    if (!el) return false;
    try {
      const s = getComputedStyle(el);
      if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
      const r = el.getBoundingClientRect();
      return r.width >= 2 && r.height >= 2;
    } catch (e) { return false; }
  };
  const blobParts = [location.href || ''];
  for (const el of all) {
    if (!el.tagName) continue;
    const cls = attr(el, 'class');
    const id = attr(el, 'id');
    if (cls) blobParts.push(cls);
    if (id) blobParts.push(id);
    const tag = el.tagName;
    if (tag === 'SCRIPT' || tag === 'LINK' || tag === 'IFRAME' || tag === 'IMG' || tag === 'INPUT' || tag === 'FORM') {
      blobParts.push(attr(el, 'src'), attr(el, 'href'), attr(el, 'name'), attr(el, 'placeholder'), attr(el, 'alt'), attr(el, 'title'), attr(el, 'action'));
    }
  }
  const blob = blobParts.join(' ');
  const VENDORS = [
    ['geetest', /(geetest|gt_captcha|geetest_holder|geetest\.com|gt4_|gt3_|gt_holder)/i],
    ['yidun', /(yidun|dun\.163\.com|nis\.netease\.com)/i],
    ['tcaptcha', /(tcaptcha|TencentCaptcha|captcha\.qq\.com|turing\.captcha)/i],
    ['dx', /(dx_captcha|dingxiang|cap\.dingxiang-inc\.com|dx_)/i],
    ['nc', /(nc-container|nc_wrapper|nc_1_n1z|baxia|aliyuncs\.com[^"']*nc)/i],
    ['turnstile', /(cf-turnstile|challenges\.cloudflare\.com|turnstile)/i],
    ['hcaptcha', /(h-captcha|hcaptcha\.com|hcaptcha)/i],
    ['recaptcha', /(g-recaptcha|recaptcha|google\.com\/recaptcha)/i],
    ['smcaptcha', /(smcaptcha|fengkongcloud)/i]
  ];
  for (const pair of VENDORS) if (pair[1].test(blob)) add(out.vendors, pair[0]);

  let bodyText = '';
  try { bodyText = ((document.body && document.body.innerText) || ''); } catch (e) {}
  // 旋转类（如“请旋转图片”“旋转验证”）
  if (/(旋转.{0,6}(拼图|验证|图片|到正确|至正确)|请旋转|拖动.{0,4}旋转)/.test(bodyText) ||
      /(rotate|captcha-rotate|rotate-captcha|jigsaw-rotate|dx_captcha_rotate)/i.test(blob)) add(out.kinds, 'rotate');
  // 文字点选
  for (const el of all) {
    if (!visible(el)) continue;
    let t = '';
    try { t = (el.innerText || '').trim(); } catch (e) {}
    if (t && t.length <= 80 && /(依次点击|按顺序点击|顺序点击|请点击|点击文字|点击图标|点击下方|点选|选出)/.test(t) && !el.querySelector('input')) {
      add(out.kinds, 'click');
      add(out.notes, t.replace(/\s+/g, ' ').slice(0, 60));
      break;
    }
  }
  // 单击验证（“点击完成验证”等）
  for (const el of all) {
    if (!visible(el)) continue;
    let t = '';
    try { t = (el.innerText || '').trim(); } catch (e) {}
    if (t && t.length <= 20 && /^(点击完成验证|点击进行验证|点击按钮进行验证|点击开始验证|点击验证|立即点击验证)$/.test(t)) {
      add(out.kinds, 'oneclick');
      add(out.notes, t);
      break;
    }
  }
  // 滑块类
  const HANDLE_RE = /(yidun_slider(?!__)|geetest_slider_button|geetest_btn_slider|nc_1_n1z|btn_slide|tcaptcha_drag_thumb|drag[-_]?(btn|handle|block|thumb)|slider?[-_]?(btn|handle|block|thumb|knob|indicator|button)|jigsaw[-_]?(btn|handle|thumb)|dx_captcha_[a-z0-9_]*(slider|knob|slide_btn|drag)|verify[-_]?(btn|handle|slider))/i;
  for (const el of all) {
    if (!visible(el)) continue;
    const cls = (attr(el, 'class') + ' ' + attr(el, 'id')).trim();
    if (cls && HANDLE_RE.test(cls) && !/__icon|_icon\b|svg|canvas/i.test(cls)) {
      add(out.kinds, 'slider');
      break;
    }
  }
  // 短信 / 邮箱验证码
  for (const el of all) {
    if (el.tagName !== 'INPUT' || !visible(el)) continue;
    const info = [attr(el, 'name'), attr(el, 'id'), attr(el, 'placeholder'), attr(el, 'aria-label'), attr(el, 'autocomplete')].join(' ');
    if (/(短信验证码|邮箱验证码|邮件验证码|手机验证码|sms.?code|email.?code|verification.?code|动态码)/i.test(info)) {
      add(out.kinds, 'sms');
      add(out.notes, info.replace(/\s+/g, ' ').slice(0, 60));
      break;
    }
  }
  // 图形字符 / 算术
  const INPUT_RE = /(captcha|verify.?code|verification.?code|验证码|图形验证码|校验码|动态码|vcode|imgcode|kaptcha|checkcode|randcode|validate.?code)/i;
  const IMG_RE = /(captcha|验证码|校验码|checkcode|randcode|validate.?code|vcode|imgcode|kaptcha|verify.?code)/i;
  let hasImg = false, hasInput = false;
  for (const el of all) {
    if (!visible(el)) continue;
    const info = [attr(el, 'name'), attr(el, 'id'), attr(el, 'placeholder'), attr(el, 'aria-label'), attr(el, 'class'), attr(el, 'src'), attr(el, 'alt'), attr(el, 'title')].join(' ');
    if (el.tagName === 'INPUT' && INPUT_RE.test(info)) hasInput = true;
    if (el.tagName === 'IMG' && IMG_RE.test(info)) hasImg = true;
  }
  if (hasImg || hasInput) add(out.kinds, 'image');
  return out;
}
"""

CAPTCHA_KIND_LABELS = {
    "slider": "滑块拼图验证码",
    "click": "文字点选验证码",
    "oneclick": "单击验证码",
    "rotate": "旋转验证码",
    "sms": "短信/邮箱验证码",
    "image": "图形字符/算术验证码",
    "unknown": "未知/其他验证码",
}
CAPTCHA_VENDOR_LABELS = {
    "geetest": "极验验证码",
    "yidun": "网易易盾验证码",
    "tcaptcha": "腾讯云验证码",
    "dx": "顶象验证码",
    "nc": "阿里云滑块验证码(nc)",
    "turnstile": "Cloudflare Turnstile",
    "hcaptcha": "hCaptcha",
    "recaptcha": "reCAPTCHA",
    "smcaptcha": "数美验证码",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def short_error(exc, limit=180):
    text = f"{type(exc).__name__}: {exc}"
    text = re.sub(r"\s+", " ", text)
    return text[:limit]


def normalize_domain(line):
    s = (line or "").strip().strip('"').strip("'")
    if not s:
        return None
    if not re.match(r"^https?://", s, re.I):
        s = "https://" + s
    m = re.match(r"^(https?)://([^/]+)", s, re.I)
    if not m:
        return None
    return f"{m.group(1).lower()}://{m.group(2)}"


def normalize_lines(raw_lines):
    seen = set()
    out = []
    for line in raw_lines:
        line = (line or "").strip()
        if not line or line.startswith("#"):
            continue
        d = normalize_domain(line)
        if not d or d in seen:
            continue
        seen.add(d)
        out.append(d)
    return out


def prompt_domains(idle_seconds=0.8):
    print("请粘贴域名（每行一个，可一次粘贴多行），粘贴后按回车即自动开始测试:", file=sys.stderr, flush=True)
    q = queue.Queue()

    def reader():
        try:
            while True:
                line = sys.stdin.readline()
                q.put(line)
                if line == "":
                    break
        except BaseException:
            q.put(None)

    threading.Thread(target=reader, daemon=True).start()
    raw_lines = []
    got_any = False
    try:
        while True:
            try:
                item = q.get(timeout=idle_seconds if got_any else None)
            except queue.Empty:
                break
            if item is None or item == "":
                break
            line = item.rstrip("\r\n")
            if line.strip() == "":
                if got_any:
                    break
                continue
            raw_lines.append(line)
            got_any = True
    except KeyboardInterrupt:
        pass
    return raw_lines


def read_domains(args):
    raw_lines = []
    if args.file:
        with open(args.file, "r", encoding="utf-8-sig") as f:
            raw_lines.extend(f.read().splitlines())
    elif not args.domains and not sys.stdin.isatty():
        raw_lines.extend(sys.stdin.read().splitlines())
    if args.domains:
        raw_lines.extend(args.domains)
    return normalize_lines(raw_lines)


def new_context(browser, args):
    return browser.new_context(
        locale="zh-CN",
        viewport={"width": 1366, "height": 900},
        ignore_https_errors=not args.verify_tls,
    )


def launch_browser(p, args):
    channels = []
    if args.channel in ("", "auto", None):
        channels = ["msedge", "chrome"]
    else:
        channels = [args.channel]
    errors = []
    for ch in channels:
        try:
            return p.chromium.launch(
                channel=ch,
                headless=not args.headed,
                args=["--disable-blink-features=AutomationControlled", "--ignore-certificate-errors"],
            )
        except Exception as e:
            errors.append(f"{ch}: {short_error(e)}")
    try:
        return p.chromium.launch(headless=not args.headed)
    except Exception as e:
        errors.append(f"chromium: {short_error(e)}")
        raise RuntimeError("无法启动浏览器（请安装 Edge/Chrome，或执行 playwright install chromium）: " + " | ".join(errors))


def detect_fields(page):
    best = None
    pass_found = False
    last_reason = None
    try:
        frames = list(page.frames)
    except Exception:
        frames = []
    for frame in frames:
        try:
            res = frame.evaluate(DETECT_FIELDS_JS)
        except Exception:
            continue
        if not isinstance(res, dict):
            continue
        if res.get("passFound"):
            pass_found = True
        if res.get("ok"):
            score = res.get("pairScore", 0) or 0
            if best is None or score > best[0]:
                best = (score, frame, res)
        elif res.get("reason"):
            last_reason = res.get("reason")
    if best:
        res = dict(best[2])
        res["frame"] = best[1]
        return res
    return {"ok": False, "passFound": pass_found, "reason": last_reason or "未检测到登录表单"}


def wait_for_login_form(page, timeout_ms):
    deadline = time.time() + max(0.2, timeout_ms / 1000.0)
    last = None
    while True:
        last = detect_fields(page)
        if last.get("ok"):
            return last
        if time.time() >= deadline:
            return last
        try:
            page.wait_for_timeout(250)
        except Exception:
            return last


def detect_captcha(page, near_password=False):
    hints = []
    try:
        frames = list(page.frames)
    except Exception:
        frames = []
    for frame in frames:
        try:
            res = frame.evaluate(DETECT_CAPTCHA_JS, near_password)
        except Exception:
            continue
        if isinstance(res, dict) and res.get("found"):
            for h in res.get("hints") or []:
                if h not in hints:
                    hints.append(h)
    return {"found": bool(hints), "hints": hints[:6]}


def wait_for_captcha(page, near_password=True, timeout=2.0):
    """短暂等待页面动态渲染出验证码（部分站点在登录表单之后才挂载验证码），返回 detect_captcha 结果。"""
    deadline = time.time() + max(0.0, timeout)
    while True:
        cap = detect_captcha(page, near_password=near_password)
        if cap.get("found") or time.time() >= deadline:
            return cap
        try:
            page.wait_for_timeout(250)
        except Exception:
            return cap


def classify_captcha(page, hints=None):
    """识别当前页面验证码的类型（厂商 + 形态）。返回 {"type","kind","vendor","label","detail"}。
    用于自动校验失败时在结果中输出验证码类型与无法自动校验的原因。"""
    vendors, kinds, notes = [], [], []

    def add(lst, v):
        if v and v not in lst:
            lst.append(v)

    try:
        frames = list(page.frames)
    except Exception:
        frames = []
    for frame in frames:
        try:
            res = frame.evaluate(CAPTCHA_TYPE_JS)
        except Exception:
            res = None
        if isinstance(res, dict):
            for v in res.get("vendors") or []:
                add(vendors, v)
            for k in res.get("kinds") or []:
                add(kinds, k)
            for n in res.get("notes") or []:
                add(notes, n)
        # iframe 地址里也可能直接暴露厂商特征
        furl = getattr(frame, "url", "") or ""
        low = furl.lower()
        for key, rex in (
            ("geetest", r"geetest|captcha\.geetest"),
            ("yidun", r"yidun|dun\.163\.com|nis\.netease\.com"),
            ("tcaptcha", r"tcaptcha|captcha\.qq\.com|turing\.captcha"),
            ("dx", r"dx_captcha|dingxiang"),
            ("nc", r"nc-container|nc_wrapper|baxia"),
            ("turnstile", r"challenges\.cloudflare\.com|turnstile"),
            ("hcaptcha", r"hcaptcha"),
            ("recaptcha", r"recaptcha"),
        ):
            if re.search(rex, low):
                add(vendors, key)

    # 用现有的页面结构探测做兜底（例如动态渲染、没有规范 class 的组件）
    for frame in frames:
        if "slider" not in kinds:
            try:
                info = frame.evaluate(WIDGET_SLIDER_JS)
                if isinstance(info, dict) and info.get("ok"):
                    add(kinds, "slider")
            except Exception:
                pass
        if "click" not in kinds:
            try:
                info = frame.evaluate(WIDGET_CLICK_JS)
                if isinstance(info, dict) and info.get("ok"):
                    add(kinds, "click")
            except Exception:
                pass
        if "rotate" not in kinds:
            try:
                hit = frame.evaluate(
                    "() => /(旋转.{0,6}(拼图|验证|图片|到正确|至正确)|请旋转|rotatecaptcha|rotate-captcha)/i.test("
                    "((document.body && document.body.innerText) || '') + ' ' + "
                    "Array.from(document.querySelectorAll('[class*=rotate],[id*=rotate]')).map(e => (e.className||'')+' '+(e.id||'')).join(' '))"
                )
                if hit:
                    add(kinds, "rotate")
            except Exception:
                pass

    # hints 兜底（检测阶段拿到但 DOM 探测没命中的情况）
    hint_txt = " ".join(str(h) for h in (hints or []))
    if hint_txt:
        if not kinds:
            if re.search(r"滑块", hint_txt):
                add(kinds, "slider")
            elif re.search(r"验证码图片|验证码输入框", hint_txt):
                add(kinds, "image")
        if not vendors:
            if re.search(r"极验|geetest", hint_txt, re.I):
                add(vendors, "geetest")
            elif re.search(r"易盾|yidun", hint_txt, re.I):
                add(vendors, "yidun")
            elif re.search(r"腾讯|tcaptcha", hint_txt, re.I):
                add(vendors, "tcaptcha")
            elif re.search(r"顶象|dx_captcha", hint_txt, re.I):
                add(vendors, "dx")

    # 形态优先级：旋转 > 点选 > 滑块 > 单击 > 短信 > 图形
    kind_order = ["rotate", "click", "slider", "oneclick", "sms", "image"]
    kind = next((k for k in kind_order if k in kinds), "")
    vendor = vendors[0] if vendors else ""

    if kind:
        kind_label = CAPTCHA_KIND_LABELS.get(kind, "未知/其他验证码")
        vendor_label = CAPTCHA_VENDOR_LABELS.get(vendor) if vendor else ""
        label = f"{vendor_label}-{kind_label}" if vendor_label else kind_label
        type_key = kind
    elif vendor:
        vendor_label = CAPTCHA_VENDOR_LABELS.get(vendor, "未知/其他验证码")
        kind_label = ""
        label = vendor_label
        type_key = vendor
    else:
        vendor_label = ""
        kind_label = "未知/其他验证码"
        label = kind_label
        type_key = "unknown"
    return {
        "type": type_key,
        "kind": kind,
        "kind_label": kind_label,
        "vendor": vendor,
        "vendor_label": vendor_label,
        "label": label,
        "detail": "；".join(notes[:3]),
        "all_kinds": kinds,
        "all_vendors": vendors,
    }


def captcha_fail_reason(cap_info, detail="", args=None):
    """给出“无法自动校验”的原因说明（结合验证码类型与自动识别失败详情）。"""
    cap_info = cap_info or {}
    kind = cap_info.get("kind") or ""
    vendor = cap_info.get("vendor") or ""
    vendor_label = cap_info.get("vendor_label") or ""
    detail = str(detail or "").strip()
    parts = []
    if args is not None and getattr(args, "no_auto_captcha", False):
        parts.append("已通过 --no-auto-captcha 关闭验证码自动识别")
    if detail:
        parts.append(detail)
    joined = "；".join(parts)
    has_model_tip = bool(re.search(r"打码平台|无旋转角度模型|OCR 不可用|OCR 出错|未定位到验证码|未检测到可自动识别的交互式验证码", joined))
    if not (args is not None and getattr(args, "no_auto_captcha", False)):
        by_type = ""
        if kind == "rotate":
            if "无旋转角度模型" not in joined and "打码平台" not in joined:
                by_type = "旋转类验证码需要角度识别模型，当前 ddddocr 离线模型不支持（未接入打码平台）"
        elif vendor_label and kind in ("slider", "click", "oneclick"):
            by_type = f"{vendor_label}的{CAPTCHA_KIND_LABELS.get(kind, kind)}自动校验未通过（缺口/文字识别或轨迹风控失败），该厂商增强风控未接入打码平台"
        elif vendor_label:
            by_type = f"{vendor_label}未接入打码平台/离线识别模型，无法自动完成校验"
        elif kind == "sms":
            by_type = "短信/邮箱验证码需要接收方手机或邮箱，无法自动获取"
        elif kind == "slider":
            by_type = "滑块缺口定位或拖动轨迹未通过验证"
        elif kind == "click":
            by_type = "点选文字识别或与提示语匹配失败"
        elif kind == "oneclick":
            by_type = "自动点击后未检测到验证通过状态"
        elif kind == "image":
            if not has_model_tip:
                by_type = "未定位到验证码图片/输入框，或 OCR 未能识别并填写"
        else:
            by_type = "未检测到可自动识别的验证码组件（可能为其他厂商/交互式验证码）"
        if by_type and by_type not in joined:
            parts.append(by_type)
    # 去重保序
    seen = []
    for p in parts:
        p = p.strip()
        if p and p not in seen:
            seen.append(p)
    return "；".join(seen) or "未检测到可自动识别的验证码组件"


_OCR_LOCK = threading.Lock()
_OCR_STATE = {"checked": False, "cmd": None, "proc": None}


def _find_ocr_cmd():
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captcha_ocr.py")
    if not os.path.exists(script):
        return None
    candidates = [[sys.executable]]
    py = shutil.which("py") or shutil.which("py.exe")
    if py:
        for ver in ("-3.13", "-3.12", "-3.11", "-3.10"):
            candidates.append([py, ver])
    for name in ("python3.13", "python3.12", "python3.11", "python3.10", "python3"):
        p = shutil.which(name)
        if p and p != sys.executable:
            candidates.append([p])
    for cmd in candidates:
        try:
            r = subprocess.run(cmd + ["-c", "import ddddocr, PIL"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=40)
            if r.returncode == 0:
                return cmd + ["-u", script]
        except Exception:
            continue
    return None


def _ocr_write(payload_line):
    """向常驻 OCR 子进程发送一行请求（base64 或 JSON 命令），返回解析后的 JSON。"""
    with _OCR_LOCK:
        if not _OCR_STATE["checked"]:
            _OCR_STATE["checked"] = True
            _OCR_STATE["cmd"] = _find_ocr_cmd()
        cmd = _OCR_STATE["cmd"]
        if not cmd:
            return None
        proc = _OCR_STATE["proc"]
        if proc is None or proc.poll() is not None:
            try:
                proc = subprocess.Popen(
                    cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, encoding="utf-8", errors="replace", bufsize=1,
                )
                _OCR_STATE["proc"] = proc
            except Exception:
                _OCR_STATE["cmd"] = None
                return None
        try:
            proc.stdin.write(payload_line + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError("OCR 进程无输出")
            return json.loads(line)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
            _OCR_STATE["proc"] = None
            return None


def _ocr_call(png_bytes):
    return _ocr_write(base64.b64encode(png_bytes).decode("ascii"))


def _ocr_cmd(obj):
    return _ocr_write(json.dumps(obj, ensure_ascii=False))


def captcha_answer(text):
    """把 OCR 文本整理成可提交的验证码；算术验证码（如 7×3=?）自动算出结果。"""
    if not text:
        return ""
    s = str(text).strip()
    m = re.search(r"(\d{1,2})\s*([+\-×xX*÷/])\s*(\d{1,2})", s)
    if m and not re.search(r"\d{3,}", s):
        a, op, b = int(m.group(1)), m.group(2).lower(), int(m.group(3))
        if op == "+":
            return str(a + b)
        if op == "-":
            return str(a - b)
        if op in ("×", "x", "*"):
            return str(a * b)
        if op in ("÷", "/") and b:
            return str(a // b) if a % b == 0 else str(round(a / b, 2))
    return re.sub(r"[^0-9A-Za-z]", "", s)


def _img_bytes_from_src(page, frame, src):
    """按图片 src（data: / 相对路径 / http）取原图字节；失败返回 None。"""
    s = (src or "").strip()
    if not s:
        return None
    try:
        if s.lower().startswith("data:"):
            if "," in s:
                return base64.b64decode(s.split(",", 1)[1])
            return None
        url = urljoin(frame.url or page.url, s)
        if not url.lower().startswith(("http://", "https://")):
            return None
        resp = page.request.get(url, timeout=8000)
        if resp.ok:
            return resp.body()
    except Exception:
        pass
    return None


def _widget_bytes(page, frame, attr_name, src):
    """取标记元素的图片数据：优先原图 src（无覆盖层、带透明通道），拿不到再退回元素截图。"""
    data = _img_bytes_from_src(page, frame, src)
    if data:
        return data
    try:
        loc = frame.locator('[%s="1"]' % attr_name).first
        return loc.screenshot(timeout=5000)
    except Exception:
        return None


def _human_drag(page, x, y, dx, steps=26):
    """在页面内用鼠标合成一段带缓动的拖动轨迹（不弹任何窗口）。"""
    import random
    page.mouse.move(x, y)
    page.wait_for_timeout(120)
    page.mouse.down()
    page.wait_for_timeout(100)
    for i in range(1, steps + 1):
        t = i / float(steps)
        e = 1 - (1 - t) ** 3
        page.mouse.move(x + dx * e, y + random.uniform(-1.2, 1.2))
        page.wait_for_timeout(random.randint(12, 26))
    page.mouse.move(x + dx + random.uniform(0.5, 1.5), y)
    page.wait_for_timeout(70)
    page.mouse.move(x + dx, y)
    page.wait_for_timeout(160)
    page.mouse.up()


def _widget_result(page, frame, timeout=4.0):
    """等待并判断交互式验证码是否通过。"""
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        try:
            st = frame.evaluate(WIDGET_STATE_JS)
        except Exception:
            st = {}
        if isinstance(st, dict):
            last = st
            text = st.get("text") or ""
            marks = " ".join(st.get("marks") or [])
            if re.search(r"验证成功|验证通过|校验成功|通过验证|success", text, re.I) or re.search(r"success|succeed|verified", marks, re.I):
                return True, "验证成功"
            if not st.get("sliderVisible") and not st.get("clickVisible") and not st.get("marks"):
                return True, "验证组件已完成并收起"
        try:
            page.wait_for_timeout(250)
        except Exception:
            break
    return False, "验证组件仍停留（未检测到成功状态）"


def _refresh_widget(page, frame):
    """点击验证码组件的刷新按钮，并重新悬停唤出面板（易盾等组件刷新后会收起）。"""
    clicked = False
    for sel in ("button.yidun_refresh", ".yidun_refresh", "[class*='refresh'][role='button']", "[class*='refresh']"):
        try:
            loc = frame.locator(sel).first
            if loc.count() and loc.is_visible():
                loc.click(timeout=1500)
                clicked = True
                break
        except Exception:
            continue
    try:
        page.wait_for_timeout(1100)
        if clicked:
            for sel in (".yidun_slider", ".yidun_control", "[class*='slider']", "[class*='control']"):
                try:
                    loc = frame.locator(sel).first
                    box = loc.bounding_box(timeout=1500)
                    if not box:
                        continue
                    cx = box["x"] + box["width"] / 2.0
                    cy = box["y"] + box["height"] / 2.0
                    page.mouse.move(cx - 2, cy)
                    page.wait_for_timeout(300)
                    page.mouse.move(cx, cy)
                    page.wait_for_timeout(1600)
                    return True
                except Exception:
                    continue
    except Exception:
        pass
    return clicked


def _solve_slider_widget(page, frame, info, attempts=3):
    """滑块拼图：ddddocr 找缺口 → 页面内鼠标拖动。返回 (ok, code, detail)。"""
    if not info.get("bg") or not info.get("piece"):
        return False, "", "定位到滑块手柄但未找到背景图/拼图块"
    last_detail = "滑块缺口识别失败"
    for attempt in range(attempts):
        bg_png = _widget_bytes(page, frame, "data-dsh-w-bg", info.get("bgSrc"))
        pc_png = _widget_bytes(page, frame, "data-dsh-w-piece", info.get("pieceSrc"))
        if not bg_png or not pc_png:
            return False, "", "滑块图片获取失败"
        out = _ocr_cmd({
            "op": "slide_match",
            "target": base64.b64encode(pc_png).decode("ascii"),
            "background": base64.b64encode(bg_png).decode("ascii"),
        })
        if not out or not out.get("ok"):
            return False, "", "滑块缺口识别失败: " + str((out or {}).get("error") or "OCR 不可用")
        try:
            piece_center_in_el = float(out.get("target_offset_x", 0)) + float(out.get("w", 0)) / 2.0
            piece_rel_bg = info["piece"]["left"] - info["bg"]["left"]
            want_center = float(out["center_x"])
            dist = want_center - piece_rel_bg - piece_center_in_el
            # 带透明通道掩膜匹配时，缺口阴影描边会让模板向左偏约 4~5px，这里补正
            if str(out.get("via", "")).startswith("mask"):
                dist += 5.0
            handle = info["handle"]
            track = info.get("track")
            if track:
                max_d = float(track["width"]) - float(handle["width"])
                dist = min(dist, max(2.0, max_d))
            dist = max(2.0, dist)
            sx = handle["left"] + handle["width"] / 2.0
            sy = handle["top"] + handle["height"] / 2.0
        except Exception as e:
            return False, "", "滑块参数计算失败: " + short_error(e)
        _human_drag(page, sx, sy, dist)
        ok, why = _widget_result(page, frame, timeout=4.0)
        if ok:
            return True, "slider:%d" % round(dist), "滑块自动拖动 %dpx 通过（缺口中心x=%.1f, %s, conf=%s）" % (
                round(dist), want_center, out.get("via", ""), out.get("confidence"))
        last_detail = "滑块拖动 %dpx 后未通过: %s" % (round(dist), why)
        if attempt < attempts - 1:
            _refresh_widget(page, frame)
            try:
                info2 = frame.evaluate(WIDGET_SLIDER_JS)
            except Exception:
                info2 = None
            if isinstance(info2, dict) and info2.get("ok"):
                info = info2
            else:
                break
    return False, "", last_detail


def _solve_click_widget(page, frame, attempts=2):
    """文字点选：检测图中文字位置 → 按提示顺序逐个点击。返回 (ok, code, detail)。"""
    last_detail = "未识别出点选文字"
    for attempt in range(attempts):
        try:
            info = frame.evaluate(WIDGET_CLICK_JS)
        except Exception as e:
            return False, "", "点选组件探测失败: " + short_error(e)
        if not isinstance(info, dict) or not info.get("ok"):
            if attempt == 0:
                return False, "", "未定位到点选验证码图片"
            break
        rect = info["rect"]
        text = info.get("text") or ""
        png = _img_bytes_from_src(page, frame, info.get("src"))
        if not png:
            try:
                png = frame.locator('[data-dsh-w-clickimg="1"]').first.screenshot(timeout=5000)
            except Exception as e:
                return False, "", "点选图片截图失败: " + short_error(e)
        out = _ocr_cmd({
            "op": "click_select",
            "img": base64.b64encode(png).decode("ascii"),
            "text": text,
        })
        if not out or out.get("error") or not out.get("ok"):
            last_detail = "点选识别失败: " + str((out or {}).get("error") or "OCR 不可用")
            _refresh_widget(page, frame)
            continue
        points = out.get("points") or []
        size = out.get("size") or [0, 0]
        W, H = float(size[0] or 0), float(size[1] or 0)
        if not points or W <= 0 or H <= 0:
            last_detail = "点选文字与提示不匹配（识别: %s）" % ",".join(out.get("chars") or [])
            _refresh_widget(page, frame)
            continue
        sx = float(rect["width"]) / W
        sy = float(rect["height"]) / H
        for px, py in points:
            try:
                page.mouse.click(rect["left"] + float(px) * sx, rect["top"] + float(py) * sy)
            except Exception as e:
                return False, "", "点选点击失败: " + short_error(e)
            page.wait_for_timeout(380)
        ok, why = _widget_result(page, frame, timeout=4.0)
        if ok:
            return True, "click:%d" % len(points), "点选自动点击 %d 个字（%s）通过" % (
                len(points), "".join(out.get("chars") or []))
        last_detail = "点选 %d 个字后未通过: %s" % (len(points), why)
        if attempt < attempts - 1:
            _refresh_widget(page, frame)
    return False, "", last_detail


def solve_widget_captcha_in_page(page, near_password=False, attempts=2):
    """在当前页面内自动完成交互式验证码（滑块拼图 / 文字点选 / 单击验证），不打开任何新窗口。
    返回 (ok, code, detail)。旋转类等无离线模型支持的类型返回失败并说明原因。"""
    try:
        frames = list(page.frames)
    except Exception:
        frames = []
    last_detail = "未检测到可自动识别的交互式验证码"
    rotate_hint = False

    # 1) 滑块拼图
    for frame in frames:
        try:
            info = frame.evaluate(WIDGET_SLIDER_JS)
        except Exception:
            continue
        if isinstance(info, dict) and info.get("ok"):
            ok, code, detail = _solve_slider_widget(page, frame, info, attempts=attempts)
            if ok:
                return True, code, detail
            last_detail = detail

    # 2) 文字点选
    for frame in frames:
        try:
            info = frame.evaluate(WIDGET_CLICK_JS)
        except Exception:
            continue
        if isinstance(info, dict) and info.get("ok"):
            ok, code, detail = _solve_click_widget(page, frame, attempts=attempts)
            if ok:
                return True, code, detail
            last_detail = detail

    # 3) 单击验证（点击完成验证 / 立即点击验证）
    for frame in frames:
        try:
            loc = frame.locator('[data-dsh-w-oneclick="1"]').first
            if loc.count():
                loc.click(timeout=3000)
                ok, why = _widget_result(page, frame, timeout=4.0)
                if ok:
                    return True, "oneclick", "单击验证已自动点击并通过"
                last_detail = "单击验证点击后未通过: " + why
        except Exception:
            continue

    # 4) 旋转类：无离线模型，给出明确说明
    for frame in frames:
        try:
            hit = frame.evaluate(
                "() => /(旋转.*拼图|旋转验证|请旋转|rotate|rotatecaptcha|rotate-captcha)/i.test("
                "((document.body && document.body.innerText) || '') + ' ' + "
                "Array.from(document.querySelectorAll('[class*=rotate],[id*=rotate],[class*=captcha],[class*=verify]')).map(e => (e.className||'')+' '+(e.id||'')).join(' '))"
            )
            if hit:
                rotate_hint = True
                break
        except Exception:
            continue
    if rotate_hint:
        return False, "", "检测到旋转类验证码：ddddocr 无旋转角度模型，纯离线无法自动识别（未接入打码平台）"
    return False, "", last_detail


def solve_captcha_in_page(page, near_password=False, attempts=3):
    """自动识别并完成验证码：先尝试图形字符/算术 OCR，再尝试页面内交互式验证码
    （滑块拼图 / 文字点选 / 单击验证）。返回 (ok, code, detail)。"""
    ok, code, detail = _solve_text_captcha_in_page(page, near_password=near_password, attempts=attempts)
    if ok:
        return ok, code, detail
    w_ok, w_code, w_detail = solve_widget_captcha_in_page(page, near_password=near_password)
    if w_ok:
        return w_ok, w_code, w_detail
    combined = []
    has_widget_detail = bool(w_detail and w_detail != "未检测到可自动识别的交互式验证码")
    if detail and not (has_widget_detail and detail == "未定位到验证码输入框/图片"):
        combined.append(detail)
    if has_widget_detail and w_detail not in combined:
        combined.append(w_detail)
    return False, "", "；".join(combined) or (w_detail or detail)


def _solve_text_captcha_in_page(page, near_password=False, attempts=3):
    """定位图形验证码，OCR 识别并填入输入框。返回 (ok, code, detail)。"""
    last_reason = ""
    try:
        frames = list(page.frames)
    except Exception:
        frames = []
    for i in range(attempts):
        target = None
        for frame in frames:
            try:
                res = frame.evaluate(CAPTCHA_TARGET_JS, near_password)
            except Exception:
                continue
            if isinstance(res, dict) and res.get("ok"):
                target = (frame, res)
                break
        if not target:
            return False, "", last_reason or "未定位到验证码输入框/图片"
        frame, _res = target
        try:
            img_loc = frame.locator('[data-dsh-captcha-img="1"]').first
            png = img_loc.screenshot(timeout=5000)
        except Exception as e:
            return False, "", "验证码截图失败: " + short_error(e)
        ocr_obj = _ocr_call(png)
        if ocr_obj is None:
            return False, "", "OCR 不可用：请安装 ddddocr（如 pip install ddddocr），或确认本机有可导入 ddddocr 的 Python（如 py -3.13）"
        if ocr_obj.get("error"):
            return False, "", "OCR 出错: " + str(ocr_obj.get("error"))[:120]
        codes = []
        for key in ("pre", "raw"):
            code = captcha_answer(ocr_obj.get(key))
            if code and code not in codes:
                codes.append(code)
        if not codes:
            last_reason = "OCR 未识别出文本"
        else:
            code = codes[0]
            last_reason = f"OCR={ocr_obj.get('raw')!r} 提交={code!r}"
            try:
                in_loc = frame.locator('[data-dsh-captcha-input="1"]').first
                fill_value(in_loc, code, 5000)
                if in_loc.input_value(timeout=5000) == code:
                    return True, code, last_reason
                last_reason = "验证码填写回读不一致"
            except Exception as e:
                last_reason = "填写验证码失败: " + short_error(e)
        if i < attempts - 1:
            try:
                img_loc.click(timeout=2000)
            except Exception:
                pass
            try:
                page.wait_for_timeout(800)
            except Exception:
                pass
    return False, "", last_reason


def open_manual_page(url):
    try:
        return bool(webbrowser.open_new_tab(url))
    except Exception:
        return False


def _manual_status_write(path, obj):
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def spawn_manual_worker(args, login_url, password, mode="post"):
    """启动独立进程：打开可见浏览器，自动填写账号密码并停在验证码界面等待手动操作。
    mode="post"：填写并提交账号密码（用于提交后才出现/服务端要求验证码的场景）；
    mode="pre" ：只填写账号密码不提交（用于登录页自带验证码的场景，用户填完验证码后自行点登录）。"""
    try:
        fd, status_file = tempfile.mkstemp(prefix="weakpass_manual_", suffix=".json")
        os.close(fd)
        try:
            os.remove(status_file)
        except Exception:
            pass
    except Exception as e:
        return False, {"error": "创建状态文件失败: " + short_error(e), "pid": None}

    env = dict(os.environ)
    env["WP_MANUAL_URL"] = login_url
    env["WP_MANUAL_USER"] = USERNAME
    env["WP_MANUAL_PASS"] = password or ""
    env["WP_MANUAL_MODE"] = mode or "post"
    env["WP_MANUAL_STATUS"] = status_file

    cmd = [
        sys.executable, os.path.abspath(__file__), "--manual-worker",
        "--channel", str(args.channel),
        "--timeout", str(args.timeout),
        "--detect-wait", str(args.detect_wait),
        "--wait", str(args.wait),
        "--step-timeout", str(args.step_timeout),
    ]
    if args.verify_tls:
        cmd.append("--verify-tls")

    kwargs = {
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        flags = 0
        flags |= getattr(subprocess, "DETACHED_PROCESS", 0)
        flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except Exception as e:
        return False, {"error": "启动手动操作进程失败: " + short_error(e), "pid": None}

    status = None
    deadline = time.time() + max(25.0, float(args.timeout) + 15.0)
    try:
        while time.time() < deadline:
            if os.path.exists(status_file):
                try:
                    with open(status_file, "r", encoding="utf-8") as f:
                        status = json.load(f)
                    if isinstance(status, dict) and status.get("status"):
                        break
                except Exception:
                    status = None
            if proc.poll() is not None:
                if status is None and os.path.exists(status_file):
                    try:
                        with open(status_file, "r", encoding="utf-8") as f:
                            status = json.load(f)
                    except Exception:
                        pass
                break
            time.sleep(0.2)
    finally:
        try:
            if os.path.exists(status_file):
                os.remove(status_file)
        except Exception:
            pass

    if isinstance(status, dict) and status.get("status") == "ready":
        status.setdefault("pid", proc.pid)
        return True, status
    msg = ""
    if isinstance(status, dict):
        msg = status.get("message") or ""
    if not msg:
        msg = "手动操作进程提前退出" if proc.poll() is not None else "等待操作窗口就绪超时"
    return False, {"error": msg, "pid": proc.pid}


def manual_worker_main(args):
    """内部模式：打开可见页面，填入账号密码提交后保持在验证码界面，等用户手动操作。"""
    url = os.environ.get("WP_MANUAL_URL", "")
    user = os.environ.get("WP_MANUAL_USER", USERNAME)
    pwd = os.environ.get("WP_MANUAL_PASS", "")
    mode = (os.environ.get("WP_MANUAL_MODE") or "post").strip().lower()
    status_file = os.environ.get("WP_MANUAL_STATUS", "")

    def report(obj):
        _manual_status_write(status_file, obj)

    if not url:
        report({"status": "error", "message": "缺少手动操作 URL"})
        return 2
    if sync_playwright is None:
        report({"status": "error", "message": "缺少 playwright 依赖"})
        return 1

    args.headed = os.environ.get("WP_MANUAL_HEADLESS") != "1"
    with sync_playwright() as p:
        browser = None
        ready_sent = False
        try:
            browser = launch_browser(p, args)
            ctx = new_context(browser, args)
            page = ctx.new_page()
            try:
                page.bring_to_front()
            except Exception:
                pass
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=int(args.timeout * 1000))
            except Exception:
                pass
            try:
                page.wait_for_timeout(800)
            except Exception:
                pass
            det = wait_for_login_form(page, max(2000, int(args.detect_wait * 1000)))
            filled = False
            submitted = False
            appeared = False
            note = ""
            if not det.get("ok"):
                note = "未找到登录表单，请手动操作: " + str(det.get("reason") or "")
            else:
                frame = det["frame"]
                user_loc = frame.locator('[data-dsh-user="1"]').first
                pass_loc = frame.locator('[data-dsh-pass="1"]').first
                try:
                    fill_value(user_loc, user, int(args.step_timeout * 1000))
                    fill_value(pass_loc, pwd, int(args.step_timeout * 1000))
                    uval = user_loc.input_value(timeout=int(args.step_timeout * 1000))
                    pval = pass_loc.input_value(timeout=int(args.step_timeout * 1000))
                    filled = (uval == user and pval == pwd)
                    if not filled:
                        note = "填写回读不一致"
                except Exception as e:
                    note = "填写账号密码失败: " + short_error(e)
                if filled and mode == "pre":
                    # 登录页自带验证码：只填好账号密码，不提交，等用户在窗口内输入验证码后自行点击登录
                    note = note or "已填入账号密码，请在窗口内完成验证码后点击登录"
                    try:
                        appeared = bool(detect_captcha(page, near_password=False).get("found"))
                    except Exception:
                        appeared = True
                elif filled:
                    try:
                        submit_info = frame.evaluate(MARK_SUBMIT_JS)
                    except Exception:
                        submit_info = {"ok": False}
                    if submit_info.get("ok"):
                        try:
                            loc = frame.locator('[data-dsh-submit="1"]').first
                            try:
                                loc.click(timeout=int(args.step_timeout * 1000))
                            except Exception:
                                loc.evaluate("el => el.click()")
                            submitted = True
                        except Exception:
                            submitted = False
                    if not submitted:
                        try:
                            pass_loc.press("Enter")
                            submitted = True
                        except Exception:
                            submitted = False
                    if submitted:
                        deadline = time.time() + max(8.0, args.wait + 5.0)
                        while time.time() < deadline:
                            try:
                                page.wait_for_timeout(300)
                                if detect_captcha(page, near_password=False).get("found"):
                                    appeared = True
                                    break
                            except Exception:
                                break
            report({
                "status": "ready", "pid": os.getpid(), "mode": mode, "filled": filled,
                "submitted": submitted, "captcha": appeared,
                "url": page.url, "message": note,
            })
            ready_sent = True
            try:
                page.bring_to_front()
            except Exception:
                pass
            # 保持窗口打开，等待手动输入验证码并登录；用户关闭窗口后进程退出
            try:
                while True:
                    page.wait_for_timeout(500)
                    if page.is_closed() or not browser.is_connected():
                        break
            except Exception:
                pass
        except Exception as e:
            if not ready_sent:
                report({"status": "error", "message": "手动操作窗口异常: " + short_error(e)})
        finally:
            try:
                browser.close()
            except Exception:
                pass
    return 0


def mark_captcha(out, hints, args, login_url, source="post", password=None, cap_info=None, fail_reason=""):
    """记录“需要验证码”结果：保存验证码类型与无法自动校验的原因，并自动打开手动操作界面。"""
    if out.get("captcha_required"):
        return
    clean = []
    for h in (hints or []):
        s = re.sub(r"\s+", " ", str(h)).strip()
        if s and s not in clean:
            clean.append(s)
    if not clean:
        clean = ["验证码/人机验证"]
    cap_info = cap_info or {}
    type_label = cap_info.get("label") or "未知/其他验证码"
    if not fail_reason:
        fail_reason = captcha_fail_reason(cap_info, "", args)
    out["captcha_required"] = True
    out["captcha_hints"] = clean[:6]
    out["captcha_source"] = source
    out["captcha_type"] = type_label
    out["captcha_type_key"] = cap_info.get("type") or "unknown"
    out["captcha_vendor"] = cap_info.get("vendor") or ""
    out["captcha_kind"] = cap_info.get("kind") or ""
    out["captcha_fail_reason"] = fail_reason
    opened = False
    worker_used = False
    info = {}
    if not args.no_manual_open:
        if password is not None:
            mode = "pre" if source == "pre" else "post"
            okw, info = spawn_manual_worker(args, login_url, password, mode=mode)
            out["manual_worker"] = info
            if okw:
                opened = True
                worker_used = True
            elif source == "pre":
                opened = open_manual_page(login_url)
        else:
            opened = open_manual_page(login_url)
    out["manual_opened"] = opened
    hint_txt = "、".join(clean[:4])
    if source == "pre":
        base = f"登录页存在验证码（{hint_txt}）；验证码类型：{type_label}；无法自动校验原因：{fail_reason}；"
    else:
        base = f"提交后检测到验证码要求（{hint_txt}）；验证码类型：{type_label}；无法自动校验原因：{fail_reason}；"
    if args.no_manual_open:
        base += "已设置不自动打开页面，请手动访问 " + login_url
    elif opened:
        if worker_used and source == "pre":
            if info.get("filled"):
                base += "已自动打开操作窗口并填入账号密码，请在窗口内手动完成验证码后点击登录"
            else:
                note = info.get("message") or "请手动填写账号密码并完成验证码"
                base += "已自动打开操作窗口，但未能自动填写账号密码（" + note + "），请手动完成验证码并登录"
        elif worker_used:
            if info.get("filled") and info.get("submitted"):
                base += "已自动打开操作窗口（已填入账号密码并提交），请在弹出的验证码界面手动输入验证码完成登录"
                if not info.get("captcha"):
                    base += "（提交后暂未检测到验证码元素，请以页面显示为准）"
            else:
                note = info.get("message") or "请手动填写账号密码并提交"
                base += "已自动打开操作窗口，但未能自动填写/提交（" + note + "），请手动完成"
        else:
            base += "已自动打开登录页，请手动完成验证码/登录"
    else:
        if password is not None and source == "post":
            err = info.get("error") if isinstance(info, dict) else ""
            base += "自动打开操作窗口失败" + ("（" + err + "）" if err else "") + "，请手动访问 " + login_url + " 并提交登录后完成验证码"
        else:
            base += "自动打开页面失败，请手动访问 " + login_url
    out["captcha_evidence"] = base


def field_desc(det):
    u = det.get("user") or {}
    p = det.get("pass") or {}

    def d(x):
        return x.get("name") or x.get("placeholder") or x.get("type") or "?"

    return f"用户名框[{d(u)}], 密码框[{d(p)}]"


def origin_of(url):
    sp = urlsplit(url)
    if sp.scheme and sp.netloc:
        return f"{sp.scheme}://{sp.netloc}"
    return None


def fill_value(locator, value, timeout_ms):
    try:
        locator.fill(value, timeout=timeout_ms)
    except Exception:
        locator.evaluate(SET_VALUE_JS, value)


def try_click_login_entry(page):
    try:
        marked = page.evaluate(MARK_ENTRY_JS)
    except Exception:
        return False
    if not marked:
        return False
    try:
        loc = page.locator('[data-dsh-entry="1"]').first
        try:
            loc.click(timeout=2000)
        except Exception:
            loc.evaluate("el => el.click()")
        return True
    except Exception:
        return False


def discover_login(browser, base, args):
    sp = urlsplit(base)
    scheme, host = sp.scheme.lower(), sp.netloc
    if not host:
        return None
    schemes = [scheme]
    if scheme == "https" and args.fallback_http:
        schemes.append("http")
    base_urls = [f"{s}://{host}/" for s in schemes]

    context = new_context(browser, args)
    page = context.new_page()
    try:
        q = deque(base_urls)
        seen = set()
        common_added = False
        active_origin = None
        clicked_urls = set()
        while q:
            url = q.popleft()
            if url in seen:
                continue
            seen.add(url)
            if len(seen) > args.max_candidates:
                break
            status = None
            try:
                resp = page.goto(url, wait_until="domcontentloaded", timeout=int(args.timeout * 1000))
                status = resp.status if resp is not None else None
            except Exception:
                pass
            try:
                page.wait_for_timeout(400)
            except Exception:
                pass
            det = wait_for_login_form(page, args.detect_wait * 1000)
            if det.get("ok"):
                return {"context": context, "page": page, "login_url": page.url, "fields": det}
            if status is not None:
                o = origin_of(page.url)
                if o:
                    active_origin = o

            anchors = []
            try:
                anchors = page.evaluate(ANCHORS_JS)
            except Exception:
                anchors = []
            added = 0
            page_netloc = urlsplit(page.url).netloc
            for href, text in anchors or []:
                if added >= 6:
                    break
                if not href:
                    continue
                low_href = href.lower()
                if low_href.startswith(("javascript:", "mailto:", "tel:")):
                    continue
                if urlsplit(href).netloc != page_netloc:
                    continue
                combined = f"{href} {text}"
                if not LOGIN_LINK_RE.search(combined):
                    continue
                if LOGIN_LINK_BAD_RE.search(combined):
                    continue
                full = urljoin(page.url, href)
                if full in seen or full in q:
                    continue
                q.append(full)
                added += 1

            if added == 0 and page.url not in clicked_urls:
                clicked_urls.add(page.url)
                if try_click_login_entry(page):
                    try:
                        page.wait_for_timeout(500)
                    except Exception:
                        pass
                    det2 = wait_for_login_form(page, args.detect_wait * 1000)
                    if det2.get("ok"):
                        return {"context": context, "page": page, "login_url": page.url, "fields": det2}

            if not q and not common_added:
                origin = active_origin or (schemes[0] + "://" + host)
                for path in COMMON_LOGIN_PATHS:
                    q.append(origin + path)
                common_added = True
        context.close()
        return None
    except Exception:
        try:
            context.close()
        except Exception:
            pass
        return None


# ---------------------------------------------------------------------------
# Network / verdict analysis
# ---------------------------------------------------------------------------

def parse_post_fields(post_data, content_type):
    if not post_data:
        return []
    post_data = post_data.strip()
    if "json" in (content_type or "").lower() or post_data.startswith("{") or post_data.startswith("["):
        try:
            obj = json.loads(post_data)
            if isinstance(obj, dict):
                return list(obj.keys())
        except Exception:
            pass
    try:
        return list(parse.parse_qs(post_data, keep_blank_values=True).keys())
    except Exception:
        return []


def find_tokens(obj):
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in TOKEN_KEYS and v not in (None, "", False, 0, [], {}):
                found.append(k)
            found.extend(find_tokens(v))
    elif isinstance(obj, list):
        for it in obj:
            found.extend(find_tokens(it))
    return found


def api_verdict_from_text(text):
    """返回 (success/fail/unknown, 简短证据描述)。"""
    if not text:
        return "unknown", ""
    stripped = text.strip()
    if stripped[:1] in "{[":
        try:
            data = json.loads(stripped)
        except Exception:
            data = None
        if data is not None:
            toks = find_tokens(data)
            fail_msg = ""
            success_msg = ""
            fail_flag = False
            success_flag = False

            def walk(o):
                nonlocal fail_msg, success_msg, fail_flag, success_flag
                if isinstance(o, dict):
                    for k, v in o.items():
                        kl = str(k).lower()
                        if kl in ("success", "ok", "pass") and v is False:
                            fail_flag = True
                        if kl in ("success", "ok", "pass") and v is True:
                            success_flag = True
                        if kl in ("msg", "message", "error", "errmsg", "errormessage", "reason") and isinstance(v, str):
                            low = v.lower()
                            if any(kw in low for kw in FAIL_KEYWORDS):
                                fail_msg = v[:80]
                            if re.search(r"成功|success|^ok$", v, re.I):
                                success_msg = v[:80]
                        walk(v)
                elif isinstance(o, list):
                    for it in o:
                        walk(it)

            walk(data)
            code_text = ""
            if isinstance(data, dict):
                code = data.get("code", data.get("status"))
                code_text = f"code={code}"
                if code in (0, 200, "0", "200") and (success_msg or re.search(r"成功|success|^ok$", str(data.get("msg", "")), re.I)):
                    success_flag = True
            if fail_msg or fail_flag:
                return "fail", fail_msg or "success=false"
            if toks:
                return "success", "响应含 " + ",".join(toks[:4])
            if success_msg:
                return "success", f"消息: {success_msg}"
            if success_flag:
                return "success", "success=true"
            return "unknown", code_text
    low = stripped.lower()
    for kw in FAIL_KEYWORDS:
        if kw in low:
            return "fail", f"响应含失败特征: {kw}"
    for kw in STRONG_SUCCESS:
        if kw in low:
            return "success", f"响应含成功特征: {kw}"
    if low in ("success", "ok"):
        return "success", "响应为 success/ok"
    return "unknown", ""


def response_text(req):
    try:
        resp = req.response()
        if resp is None:
            return None, None, ""
        status = resp.status
        try:
            text = resp.text()
        except Exception:
            text = ""
        return resp, status, text
    except Exception:
        return None, None, ""


def analyze_requests(captured, password, args):
    best = None
    best_score = -1
    for rec in captured:
        req = rec["request"]
        url = rec["url"]
        method = rec["method"]
        post = rec.get("post_data") or ""
        headers = rec.get("headers") or {}
        ctype = ""
        for k, v in headers.items():
            if k.lower() == "content-type":
                ctype = v
                break
        if STATIC_EXT_RE.search(url):
            continue
        score = 0
        if password and password in post:
            score += 40
        if re.search(r"pass(word)?|pwd|passwd", post, re.I):
            score += 20
        if re.search(r"(login|sign-?in|auth|passport|session|token)", url, re.I):
            score += 15
        if method in ("POST", "PUT", "PATCH"):
            score += 5
        if rec.get("resource_type") in ("xhr", "fetch"):
            score += 10
        if score < 15:
            continue
        resp, status, text = response_text(req)
        if status is None:
            try:
                status = req.response().status if req.response() is not None else None
            except Exception:
                pass
        fields = parse_post_fields(post, ctype)
        verdict, sig = api_verdict_from_text(text)
        if resp is not None:
            try:
                rh = resp.headers or {}
            except Exception:
                rh = {}
        snippet = re.sub(r"\s+", " ", text or "")[:400]
        info = {
            "method": method,
            "url": url,
            "fields": fields,
            "content_type": ctype,
            "status": status,
            "response_snippet": snippet,
            "verdict": verdict,
            "signal": sig,
            "score": score,
        }
        if status is not None and status >= 400 and verdict == "unknown":
            info["verdict"] = "fail"
            info["signal"] = f"HTTP {status}"
        if score > best_score:
            best_score = score
            best = info
    return best


def is_login_url(url):
    try:
        sp = urlsplit(url)
    except Exception:
        return False
    path = (sp.path or "/") + ("#" + sp.fragment if sp.fragment else "")
    return bool(LOGIN_PATH_RE.search(path))


def judge_attempt(pre, post, api, clicked, det, new_cookies, captcha_after=None, captcha_before=None):
    parts = [field_desc(det), "填充回读一致"]
    if not clicked:
        parts.append("未找到登录按钮，已用回车提交")

    api_verdict = (api or {}).get("verdict", "unknown")
    if api and api.get("url"):
        bid = f"接口 {api.get('method')} {api.get('url')}"
        if api.get("fields"):
            bid += " [字段: " + ",".join(str(f) for f in api["fields"]) + "]"
        if api.get("status"):
            bid += f" -> HTTP {api['status']}"
        if api.get("signal"):
            bid += f" ({api['signal']})"
        parts.append(bid)

    page_text = post.get("text") or ""
    low = page_text.lower()
    url_before = pre.get("url") or ""
    url_after = post.get("url") or ""
    still_login = (url_after == url_before) or is_login_url(url_after)
    left_login = url_after != url_before and not is_login_url(url_after)

    fail_in_page = next((kw for kw in FAIL_KEYWORDS if kw in low), None)
    strong_dom = next((kw for kw in STRONG_SUCCESS if kw in low), None)
    weak_dom = next((kw for kw in WEAK_SUCCESS if kw in low), None)
    new_tokens = [k for k in (post.get("storageTokens") or []) if k not in (pre.get("storageTokens") or [])]
    before_hints = set((captcha_before or {}).get("hints") or [])
    captcha_hints = [h for h in ((captcha_after or {}).get("hints") or []) if h not in before_hints]
    api_captcha = False
    if api:
        api_text = (api.get("signal") or "") + " " + (api.get("response_snippet") or "")
        if CAPTCHA_REQUIRE_RE.search(api_text):
            api_captcha = True
    page_captcha = bool(CAPTCHA_REQUIRE_RE.search(page_text))
    if api_captcha and "接口返回验证码要求" not in captcha_hints:
        captcha_hints.append("接口返回验证码要求")
    if page_captcha and "页面提示需要验证码" not in captcha_hints:
        captcha_hints.append("页面提示需要验证码")

    hard_success = []
    if api_verdict == "success":
        hard_success.append("接口返回成功特征")
    if new_tokens:
        hard_success.append("新增会话存储: " + ",".join(new_tokens[:4]))
    if strong_dom:
        hard_success.append(f"页面出现: {strong_dom}")

    if hard_success:
        verdict = "success"
        parts.append("命中: " + "; ".join(hard_success))
    elif api_captcha or page_captcha:
        # 接口或页面文字明确提示验证码问题（如“验证码错误/验证码不能为空/请完成验证”）
        verdict = "captcha"
        parts.append("需要验证码: " + "、".join(captcha_hints[:6]))
        if api and api.get("response_snippet"):
            parts.append("服务端响应: " + str(api["response_snippet"])[:240])
    elif api_verdict == "fail" or fail_in_page:
        # 接口/页面已明确给出账号或密码错误时，以密码校验结果为准；
        # 登录页本来就自带的验证码控件（提交前就检测到）不算“需要验证码”，
        # 否则自动填写验证码后的密码错误会被误判成验证码并要求人工处理
        verdict = "fail"
        why = []
        if api_verdict == "fail":
            why.append("接口返回失败特征")
        if fail_in_page:
            why.append(f"页面出现: {fail_in_page}")
        parts.append("失败特征: " + "; ".join(why))
    elif captcha_hints:
        # 提交前没有、提交后才出现的新验证码元素 → 判定为需要验证码
        verdict = "captcha"
        parts.append("需要验证码: " + "、".join(captcha_hints[:6]))
        if api and api.get("response_snippet"):
            parts.append("服务端响应: " + str(api["response_snippet"])[:240])
    elif left_login and (not post.get("hasVisiblePassword") or weak_dom):
        verdict = "success"
        parts.append(f"登录后跳转到 {url_after}" + (f" 且页面出现 {weak_dom}" if weak_dom else ""))
    else:
        verdict = "unknown"
        if new_cookies:
            parts.append("新增Cookie: " + ",".join(sorted(new_cookies)[:6]))
        if still_login:
            parts.append(f"仍停留在登录页/表单: {url_after}")

    if verdict == "fail" and new_cookies:
        parts.append("新增Cookie: " + ",".join(sorted(new_cookies)[:6]))
    return verdict, "；".join(parts), captcha_hints


# ---------------------------------------------------------------------------
# Per-domain flow
# ---------------------------------------------------------------------------

def _refresh_text_captcha(page):
    """重新识别前先点一下图形验证码刷新，避免复填上一轮已被服务端判定错误的旧码。"""
    try:
        frames = list(page.frames)
    except Exception:
        frames = []
    for frame in frames:
        try:
            res = frame.evaluate(CAPTCHA_TARGET_JS, False)
        except Exception:
            continue
        if isinstance(res, dict) and res.get("ok"):
            try:
                frame.locator('[data-dsh-captcha-img="1"]').first.click(timeout=2000)
                page.wait_for_timeout(700)
            except Exception:
                pass
            return


def submit_login_once(page, ctx, frame, det, pwd, args, captcha_before=None):
    """在当前页面提交一次账号密码并判定本次结果。返回 (api, verdict, evidence, captcha_hints)。"""
    captured = []

    def on_request(req):
        try:
            method = req.method.upper()
            rt = req.resource_type
            if rt in ("xhr", "fetch") or method not in ("GET", "HEAD"):
                captured.append({
                    "request": req,
                    "url": req.url,
                    "method": method,
                    "resource_type": rt,
                    "post_data": req.post_data,
                    "headers": dict(req.headers or {}),
                })
        except Exception:
            pass

    page.on("request", on_request)
    try:
        cbefore = {c["name"] for c in ctx.cookies()}
    except Exception:
        cbefore = set()
    try:
        pre = page.evaluate(GET_STATE_JS)
    except Exception:
        pre = {"url": page.url, "storageTokens": [], "text": ""}

    clicked = False
    try:
        submit_info = frame.evaluate(MARK_SUBMIT_JS)
    except Exception:
        submit_info = {"ok": False}
    if submit_info.get("ok"):
        try:
            loc = frame.locator('[data-dsh-submit="1"]').first
            try:
                loc.click(timeout=int(args.step_timeout * 1000))
            except Exception:
                loc.evaluate("el => el.click()")
            clicked = True
        except Exception:
            clicked = False
    if not clicked:
        try:
            frame.locator('[data-dsh-pass="1"]').first.press("Enter")
        except Exception:
            pass

    try:
        page.wait_for_load_state("domcontentloaded", timeout=int(args.wait * 1000))
    except Exception:
        pass
    try:
        page.wait_for_timeout(int(args.wait * 1000))
    except Exception:
        pass
    try:
        page.remove_listener("request", on_request)
    except Exception:
        pass
    try:
        post = page.evaluate(GET_STATE_JS)
    except Exception:
        post = {"url": page.url, "storageTokens": [], "text": "", "hasVisiblePassword": True}
    try:
        cafter = {c["name"] for c in ctx.cookies()}
    except Exception:
        cafter = set()
    new_cookies = cafter - cbefore

    api = analyze_requests(captured, pwd, args)
    captcha_after = detect_captcha(page, near_password=False)
    verdict, evidence, cap_hints = judge_attempt(
        pre, post, api, clicked, det, new_cookies, captcha_after, captcha_before
    )
    return api, verdict, evidence, cap_hints


def test_domain(domain, args):
    out = {
        "domain": domain, "result": "无法判断", "hits": [], "attempts": [],
        "login_url": "", "api": None, "evidence": "",
        "captcha_type": "", "captcha_fail_reason": "",
    }
    with sync_playwright() as p:
        browser = None
        try:
            browser = launch_browser(p, args)
            discovery = discover_login(browser, domain, args)
            if not discovery:
                out["evidence"] = "未自动发现登录入口（未找到可见的用户名+密码框）"
                return out
            login_url = discovery["page"].url
            out["login_url"] = login_url
            disc_context = discovery["context"]
            disc_page = discovery["page"]
            try:
                solved_retries = {}
                reuse_disc = True
                for idx, pwd in enumerate(list(PASSWORDS)):
                    attempt = {"password": pwd, "verdict": "unknown", "evidence": ""}
                    auto_captcha = None
                    ctx = None
                    page = None
                    if reuse_disc:
                        reuse_disc = False
                        ctx = disc_context
                        page = disc_page
                    else:
                        try:
                            ctx = new_context(browser, args)
                            page = ctx.new_page()
                            page.goto(login_url, wait_until="domcontentloaded", timeout=int(args.timeout * 1000))
                            page.wait_for_timeout(500)
                        except Exception as e:
                            attempt["evidence"] = "重新打开登录页失败: " + short_error(e)
                            out["attempts"].append(attempt)
                            if ctx is not None:
                                try:
                                    ctx.close()
                                except Exception:
                                    pass
                            continue
                    try:
                        # 每轮提交前都会尝试自动识别验证码：
                        #   round 0 —— 登录页自带验证码（或等待其动态渲染出来）
                        #   round 1+ —— 提交后被服务端要求验证码 / 上一轮验证码被判定错误时，
                        #              刷新验证码并重新识别后在同一页面再次提交（最多 4 次重试）
                        max_rounds = 1 if args.no_auto_captcha else 5
                        round_idx = 0
                        stop_password_loop = False
                        while round_idx < max_rounds:
                            if round_idx > 0:
                                _refresh_text_captcha(page)
                            det = detect_fields(page)
                            if not det.get("ok"):
                                attempt["verdict"] = "unknown"
                                attempt["evidence"] = "字段校验失败: " + (det.get("reason") or "未检测到登录表单")
                                out["attempts"].append(attempt)
                                break
                            frame = det["frame"]
                            user_loc = frame.locator('[data-dsh-user="1"]').first
                            pass_loc = frame.locator('[data-dsh-pass="1"]').first
                            if round_idx == 0:
                                cap_now = wait_for_captcha(
                                    page, near_password=True, timeout=min(2.0, max(0.5, float(args.wait)))
                                )
                            else:
                                cap_now = detect_captcha(page, near_password=False)
                            if cap_now.get("found"):
                                source = "pre" if round_idx == 0 else "post"
                                if args.no_auto_captcha:
                                    cap_info = classify_captcha(page, cap_now.get("hints") or [])
                                    fail_reason = captcha_fail_reason(cap_info, "", args)
                                    attempt["verdict"] = "captcha"
                                    attempt["captcha_type"] = cap_info.get("label")
                                    attempt["captcha_fail_reason"] = fail_reason
                                    attempt["evidence"] = (
                                        "检测到验证码（验证码类型：" + str(cap_info.get("label"))
                                        + "；无法自动校验原因：" + fail_reason + "）"
                                    )
                                    out["attempts"].append(attempt)
                                    mark_captcha(out, cap_now.get("hints") or [], args, login_url,
                                                 source=source, password=pwd,
                                                 cap_info=cap_info, fail_reason=fail_reason)
                                    stop_password_loop = True
                                    break
                                cap_ok, cap_code, cap_detail = solve_captcha_in_page(
                                    page, near_password=(round_idx == 0)
                                )
                                if cap_ok:
                                    auto_captcha = {"code": cap_code, "detail": cap_detail}
                                    attempt["captcha"] = auto_captcha
                                else:
                                    cap_info = classify_captcha(page, cap_now.get("hints") or [])
                                    fail_reason = captcha_fail_reason(cap_info, cap_detail, args)
                                    attempt["verdict"] = "captcha"
                                    attempt["captcha_type"] = cap_info.get("label")
                                    attempt["captcha_fail_reason"] = fail_reason
                                    attempt["evidence"] = (
                                        "验证码自动识别失败（验证码类型：" + str(cap_info.get("label"))
                                        + "；原因：" + fail_reason + "）"
                                    )
                                    out["attempts"].append(attempt)
                                    mark_captcha(out, cap_now.get("hints") or [], args, login_url,
                                                 source=source, password=pwd,
                                                 cap_info=cap_info, fail_reason=fail_reason)
                                    stop_password_loop = True
                                    break
                            try:
                                fill_value(user_loc, USERNAME, int(args.step_timeout * 1000))
                                fill_value(pass_loc, pwd, int(args.step_timeout * 1000))
                                uval = user_loc.input_value(timeout=int(args.step_timeout * 1000))
                                pval = pass_loc.input_value(timeout=int(args.step_timeout * 1000))
                            except Exception as e:
                                attempt["evidence"] = f"{field_desc(det)}；填充失败: {short_error(e)}"
                                out["attempts"].append(attempt)
                                break
                            if uval != USERNAME or pval != pwd:
                                attempt["evidence"] = f"{field_desc(det)}；填充回读不一致（用户名框读到 {uval!r}，密码框长度不一致）"
                                out["attempts"].append(attempt)
                                break
                            api, verdict, evidence, cap_hints = submit_login_once(
                                page, ctx, frame, det, pwd, args, cap_now
                            )
                            if api and not out["api"]:
                                out["api"] = api
                            attempt["verdict"] = verdict
                            attempt["evidence"] = evidence
                            attempt["api"] = api
                            out["attempts"].append(attempt)
                            if verdict == "success":
                                out["hits"].append({"password": pwd, "evidence": evidence})
                                stop_password_loop = True
                                break
                            if verdict == "captcha":
                                if round_idx < max_rounds - 1:
                                    solved_retries[pwd] = solved_retries.get(pwd, 0) + 1
                                    round_idx += 1
                                    attempt = {"password": pwd, "verdict": "unknown", "evidence": ""}
                                    if auto_captcha is not None:
                                        attempt["captcha"] = auto_captcha
                                    continue
                                cap_info = classify_captcha(page, cap_hints)
                                last_detail = (
                                    "已自动识别并提交验证码，但服务端仍返回验证码要求/判定验证码错误"
                                    "（共提交 %d 轮）" % (round_idx + 1)
                                )
                                if auto_captcha and auto_captcha.get("detail"):
                                    last_detail += "；最后识别：" + str(auto_captcha["detail"])[:160]
                                fail_reason = captcha_fail_reason(cap_info, last_detail, args)
                                attempt["captcha_type"] = cap_info.get("label")
                                attempt["captcha_fail_reason"] = fail_reason
                                attempt["evidence"] = (
                                    str(attempt.get("evidence") or "")
                                    + "；验证码类型：" + str(cap_info.get("label"))
                                    + "；无法自动校验原因：" + fail_reason
                                )
                                mark_captcha(out, cap_hints, args, login_url, source="post", password=pwd,
                                             cap_info=cap_info, fail_reason=fail_reason)
                                stop_password_loop = True
                            break
                        if stop_password_loop:
                            break
                    except Exception as e:
                        attempt["evidence"] = "尝试异常: " + short_error(e)
                        out["attempts"].append(attempt)
                    finally:
                        if ctx is not None and ctx is not disc_context:
                            try:
                                ctx.close()
                            except Exception:
                                pass
            finally:
                try:
                    disc_context.close()
                except Exception:
                    pass

            # 每个密码取最后一次尝试的结果（自动识别验证码过程中的中间“需要验证码”尝试不算最终结果）
            last_by_pwd = {}
            for a in out["attempts"]:
                last_by_pwd[a.get("password")] = a
            if out["hits"]:
                out["result"] = "有漏洞"
            elif out.get("captcha_required"):
                out["result"] = "需要验证码"
            elif last_by_pwd and all(a.get("verdict") == "fail" for a in last_by_pwd.values()):
                out["result"] = "无漏洞"
            else:
                out["result"] = "无法判断"
            if out["result"] == "有漏洞":
                out["evidence"] = out["hits"][0].get("evidence") or ""
            elif out["result"] == "需要验证码":
                out["evidence"] = out.get("captcha_evidence", "")
            elif out["result"] == "无漏洞":
                evs = [a.get("evidence") for a in last_by_pwd.values() if a.get("evidence")]
                out["evidence"] = "；".join(evs[:2])
            elif out["attempts"]:
                if out["result"] == "无法判断":
                    evs = [a.get("evidence") for a in out["attempts"] if a.get("evidence")]
                    if evs:
                        out["evidence"] = " | ".join(evs)
                else:
                    out["evidence"] = out["attempts"][-1].get("evidence") or ""
            return out
        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="批量弱口令自动测试（浏览器自动寻找登录入口/接口）")
    ap.add_argument("--manual-worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--file", help="域名列表文件，每行一个")
    ap.add_argument("--headed", action="store_true", help="显示浏览器窗口（默认无头后台）")
    ap.add_argument("--channel", default="auto", help="浏览器通道: auto/msedge/chrome/chromium，默认 auto")
    ap.add_argument("--timeout", type=float, default=15.0, help="页面打开超时秒数，默认 15")
    ap.add_argument("--detect-wait", type=float, default=2.0, help="每个候选页面等待登录表单出现的秒数，默认 2")
    ap.add_argument("--wait", type=float, default=3.0, help="提交后等待响应/跳转的秒数，默认 3")
    ap.add_argument("--step-timeout", type=float, default=5.0, help="填写/点击操作超时秒数，默认 5")
    ap.add_argument("--threads", type=int, default=1, help="并发域名数，默认 1")
    ap.add_argument("--max-candidates", type=int, default=20, help="每个域名最多尝试的登录页候选数，默认 20")
    ap.add_argument("--no-manual-open", action="store_true",
                    help="验证码无法自动校验时不自动打开浏览器界面，只在结果中输出域名、验证码类型和失败原因")
    ap.add_argument("--no-auto-captcha", action="store_true",
                    help="关闭验证码自动识别（图形/算术 OCR、滑块拼图、文字点选、单击验证），全部回退人工流程")
    ap.add_argument("--verify-tls", action="store_true", help="校验 HTTPS 证书（默认忽略）")
    ap.add_argument("--no-fallback-http", dest="fallback_http", action="store_false", default=True,
                    help="https 失败时不回退 http")
    ap.add_argument("--output", default="weakpass_browser_results.csv", help="结果 CSV 路径")
    ap.add_argument("--api-output", default="discovered_login_apis.json", help="自动发现的登录接口 JSON 路径")
    ap.add_argument("domains", nargs="*", help="域名，可多个")
    args = ap.parse_args()

    if args.manual_worker:
        return manual_worker_main(args)
    if sync_playwright is None:
        print("缺少 playwright 依赖，请先执行: pip install playwright", file=sys.stderr)
        return 1

    if not args.file and not args.domains and sys.stdin.isatty():
        domains = normalize_lines(prompt_domains())
    else:
        domains = read_domains(args)
    if not domains:
        print("没有可测试的域名。", file=sys.stderr)
        return 2

    print(f"[*] 浏览器自动模式：{len(domains)} 个域名，账号 {USERNAME}，密码 {PASSWORDS}", file=sys.stderr)
    results = []
    workers = max(1, args.threads)
    if workers == 1:
        for d in domains:
            r = test_domain(d, args)
            results.append(r)
            print_result(r)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {pool.submit(test_domain, d, args): d for d in domains}
            for fut in as_completed(futs):
                d = futs[fut]
                try:
                    r = fut.result()
                except Exception as e:
                    r = {"domain": d, "result": "无法判断", "hits": [], "attempts": [], "login_url": "",
                         "api": None, "evidence": "内部异常: " + short_error(e)}
                results.append(r)
                print_result(r)

    order = {"有漏洞": 0, "无漏洞": 1, "需要验证码": 2, "无法判断": 3}
    results.sort(key=lambda x: (order.get(x["result"], 4), x["domain"]))
    print("\n================ 汇总 ================")
    for label in ("有漏洞", "无漏洞", "需要验证码", "无法判断"):
        items = [r for r in results if r["result"] == label]
        print(f"{label}: {len(items)}")
        for r in items:
            if label == "有漏洞":
                print(f"  - {r['domain']}  ({','.join(h['password'] for h in r['hits'])})")
            elif label == "需要验证码":
                opened = "已打开手动操作窗口" if r.get("manual_opened") else "请手动访问登录页"
                print(f"  - {r['domain']}  类型={r.get('captcha_type', '')}  原因={r.get('captcha_fail_reason', '')}  {r.get('login_url', '')}  {opened}")
            else:
                print(f"  - {r['domain']}  {r.get('evidence', '')[:180]}")

    try:
        with open(args.output, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["domain", "result", "password", "login_url", "api_method", "api_url", "api_fields", "evidence",
                        "captcha_type", "captcha_fail_reason"])
            for r in results:
                api = r.get("api") or {}
                pwds = ",".join(h["password"] for h in r["hits"]) if r["hits"] else ""
                ev = r.get("evidence", "")
                w.writerow([
                    r["domain"], r["result"], pwds, r.get("login_url", ""),
                    api.get("method", ""), api.get("url", ""),
                    ",".join(str(x) for x in (api.get("fields") or [])), ev,
                    r.get("captcha_type", ""), r.get("captcha_fail_reason", ""),
                ])
        print(f"\nCSV 已写入: {args.output}")
    except Exception as e:
        print(f"CSV 写入失败: {e}", file=sys.stderr)

    try:
        api_dump = []
        for r in results:
            if r.get("api"):
                api_dump.append({
                    "domain": r["domain"],
                    "login_url": r.get("login_url", ""),
                    "api": r["api"],
                })
        with open(args.api_output, "w", encoding="utf-8") as f:
            json.dump(api_dump, f, ensure_ascii=False, indent=2)
        print(f"发现的登录接口已写入: {args.api_output}")
    except Exception as e:
        print(f"接口 JSON 写入失败: {e}", file=sys.stderr)
    return 0


def print_result(r):
    if r["result"] == "有漏洞":
        pwd_list = ",".join(h["password"] for h in r["hits"])
        api = r.get("api") or {}
        api_txt = f"{api.get('method')} {api.get('url')}" if api.get("url") else "未捕获"
        print(f"[有漏洞] {r['domain']}  密码={pwd_list}  接口={api_txt}  登录页={r.get('login_url', '')}", flush=True)
    elif r["result"] == "无漏洞":
        print(f"[无漏洞] {r['domain']}", flush=True)
    elif r["result"] == "需要验证码":
        hints = "、".join(r.get("captcha_hints") or [])
        source = "页面加载时" if r.get("captcha_source") == "pre" else "提交后服务端要求"
        cap_type = r.get("captcha_type") or "未知/其他验证码"
        fail_reason = r.get("captcha_fail_reason") or "未检测到可自动识别的验证码组件"
        if source == "页面加载时":
            opened = "验证码无法自动校验，已自动打开页面，请手动完成验证码/登录" if r.get("manual_opened") else "验证码无法自动校验，请手动访问登录页处理"
        elif r.get("manual_opened"):
            info = r.get("manual_worker") or {}
            if info.get("filled") and info.get("submitted"):
                opened = "验证码无法自动校验，已打开操作窗口并提交账号密码，请在验证码界面手动输入验证码"
            elif info.get("filled"):
                opened = "验证码无法自动校验，已打开操作窗口并填入账号密码，请在窗口内手动完成验证码并点击登录"
            elif info:
                opened = "验证码无法自动校验，已打开操作窗口，但未能自动填写/提交，请手动完成"
            else:
                opened = "验证码无法自动校验，已打开操作窗口，请手动处理验证码"
        else:
            opened = "验证码无法自动校验，请手动访问登录页并提交后处理验证码"
        print(f"[需要验证码] {r['domain']}  登录页={r.get('login_url', '')}  检测={source}  验证码类型={cap_type}  无法自动校验原因={fail_reason}  提示={hints}  {opened}", flush=True)
    else:
        print(f"[无法判断] {r['domain']}  原因={r.get('evidence', '')}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
