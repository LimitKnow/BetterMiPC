// node --test tests/header_actions.cjs
// 只加载项目自己的 A1 脚本，使用最小 DOM 验证下载与安装期间的按钮状态。
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");
const script = fs.readFileSync(path.join(__dirname, "../assets/bettermipc.js"), "utf8");

function simulate(store, migrate, labels) {
  const items = labels.map(textContent => ({
    textContent,
    attrs: {},
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
    hasAttribute(k) { return k in this.attrs; },
    removeAttribute(k) { delete this.attrs[k]; }
  }));
  const header = { querySelectorAll: () => items, setAttribute() {} };
  const document = {
    querySelector: selector => selector.includes("header-actions") ? header : null,
    getElementById: () => null
  };
  const window = {
    __BETTERMIPC_CONFIG__: { top_app_store: store, top_migrate: migrate },
    requestAnimationFrame: fn => fn(),
    addEventListener() {},
    console: { warn(msg, err) { throw err; } }
  };
  vm.runInNewContext(script, { window, document, console: window.console });
  return items.map(item => item.attrs["data-slim-hidden"] === "1");
}

test("普通文案、下载进度与安装状态保持各自的隐藏选项", () => {
  for (const labels of [["应用商店", "换机助手"], ["下载中 52%", "安装中..."]]) {
    assert.deepEqual(simulate("hide", "keep", labels), [true, false]);
    assert.deepEqual(simulate("keep", "hide", labels), [false, true]);
    assert.deepEqual(simulate("hide", "hide", labels), [true, true]);
  }
});

test("A2 移除一个入口后，A1 正确识别另一个进度按钮", () => {
  assert.deepEqual(simulate("remove", "hide", ["下载中30%"]), [true]);
  assert.deepEqual(simulate("hide", "remove", ["安装中..."]), [true]);
  assert.deepEqual(simulate("remove", "keep", ["安装中..."]), [false]);
});

test("未知文案或按钮数量不符时不按顺序隐藏", () => {
  assert.deepEqual(simulate("hide", "hide", ["其他功能", "开通"]), [false, false]);
  assert.deepEqual(simulate("hide", "keep", ["下载中8%"]), [false]);
});
