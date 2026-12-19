/* ==========================================================================
 * BetterMiPC - Adaptive Layout & Hide Controller (A1)
 * 配置由 Rust 补丁器在顶部注入 window.__BETTERMIPC_CONFIG__
 * ========================================================================== */
(function () {
  "use strict";

  var cfg = window.__BETTERMIPC_CONFIG__ || {
    top_app_store: "keep",
    top_migrate: "keep",
    nav_feedback: "keep",
    home_banner: "keep",
    home_cleaner: "keep",
    home_boot_boost: "keep",
    home_driver: "keep",
    home_perf_mode: "keep",
    home_battery: "keep",
    tool_display: "keep",
    tool_cleaner: "keep",
    tool_boot_boost: "keep"
  };

  function isOff(key) {
    return cfg[key] === "hide" || cfg[key] === "remove";
  }

  function setHidden(el, hidden) {
    if (!el) return;
    if (hidden) {
      if (el.getAttribute("data-slim-hidden") !== "1") {
        el.setAttribute("data-slim-hidden", "1");
      }
    } else if (el.hasAttribute("data-slim-hidden")) {
      el.removeAttribute("data-slim-hidden");
    }
  }

  function trimText(el) {
    return (el && el.textContent ? el.textContent : "").replace(/\s+/g, "").trim();
  }

  function applyHeaderActions() {
    var container = document.querySelector('[class*="header-actions--"]');
    if (!container) return;

    var items = Array.prototype.slice.call(
      container.querySelectorAll('[class*="action-item--"]')
    );
    // 6.0.2.30 下载或安装时两个按钮都可能只显示进度。A2 已移除的项不参与排序。
    var actions = ["top_app_store", "top_migrate"].filter(function (key) {
      return cfg[key] !== "remove";
    });
    var visibleCount = 0;
    var firstMarked = false;

    for (var i = 0; i < items.length; i++) {
      var item = items[i];
      var text = trimText(item);
      var hide = false;

      if (text.indexOf("应用商店") !== -1) {
        hide = isOff("top_app_store");
      } else if (text.indexOf("换机助手") !== -1) {
        hide = isOff("top_migrate");
      } else if (items.length === actions.length && /^(下载中|安装中)/.test(text)) {
        hide = isOff(actions[i]);
      }

      setHidden(item, hide);
      item.removeAttribute("data-slim-first-visible");
      if (!hide) {
        visibleCount++;
        if (!firstMarked) {
          item.setAttribute("data-slim-first-visible", "1");
          firstMarked = true;
        }
      }
    }

    container.setAttribute("data-slim-visible-actions", String(visibleCount));
  }

  function applySidebar() {
    var sideBar = document.querySelector('[class*="side-bar--"]');
    if (!sideBar) return;

    var hideFeedback = isOff("nav_feedback");
    if (hideFeedback) {
      sideBar.setAttribute("data-slim-no-feedback", "1");
    } else {
      sideBar.removeAttribute("data-slim-no-feedback");
    }

    var topGroup = sideBar.querySelector('[class*="top-group--"]') || sideBar;
    var children = Array.prototype.slice.call(topGroup.children || []);
    for (var i = 0; i < children.length; i++) {
      var child = children[i];
      var text = trimText(child);
      if (text === "反馈" || text.indexOf("反馈") !== -1) {
        setHidden(child, hideFeedback);
        if (i > 0) {
          if (hideFeedback) {
            children[i - 1].setAttribute("data-slim-hide-divider", "1");
          } else {
            children[i - 1].removeAttribute("data-slim-hide-divider");
          }
        }
      }
    }
  }

  function classifyTopCard(card) {
    if (card.querySelector('[class*="battery-card--"]')) return "battery";
    if (card.querySelector('[class*="cleanup-card--"]')) return "cleaner";
    if (card.querySelector('[class*="carousel-card--"]')) return "banner";
    var text = trimText(card);
    if (
      text.indexOf("剩余电量") !== -1 ||
      text.indexOf("已充满") !== -1 ||
      text.indexOf("可用时间") !== -1 ||
      text.indexOf("智能充电") !== -1 ||
      text.indexOf("养护充电") !== -1
    ) {
      return "battery";
    }
    if (text.indexOf("清理") !== -1 || text.indexOf("垃圾") !== -1) return "cleaner";
    if (text.indexOf("换机助手") !== -1 || text.indexOf("清洁") !== -1 || text.indexOf("了解") !== -1) {
      return "banner";
    }
    return "unknown";
  }

  function classifyBottomCard(card) {
    if (card.querySelector('[class*="speedup-card-"]')) return "boot_boost";
    if (card.querySelector('[class*="driver-card-"]')) return "driver";
    if (card.querySelector('[class*="file-trans-img--"]')) return "file_trans";
    if (card.querySelector('[class*="share-desktop-img--"]')) return "share_desktop";
    var text = trimText(card);
    if (text.indexOf("开机加速") !== -1) return "boot_boost";
    if (text.indexOf("驱动管理") !== -1) return "driver";
    if (text.indexOf("小米互传") !== -1) return "file_trans";
    if (text.indexOf("妙享桌面") !== -1) return "share_desktop";
    return "unknown";
  }

  function applyHomeLayout() {
    var content = document.querySelector('[class*="home-content--"]');
    if (!content) return;

    var topRow = content.querySelector('[class*="home-content__top--"]');
    var bottomRow = content.querySelector('[class*="home-content__bottom--"]');

    var topVisible = 0;
    var soleBatteryCompact = false;
    var compactBattery = isOff("home_perf_mode");

    if (topRow) {
      var topCards = Array.prototype.slice.call(topRow.children || []);
      var visibleTopKinds = [];
      for (var i = 0; i < topCards.length; i++) {
        var card = topCards[i];
        var kind = classifyTopCard(card);
        card.setAttribute("data-slim-card", kind);

        var hide = false;
        if (kind === "banner") hide = isOff("home_banner");
        else if (kind === "cleaner") hide = isOff("home_cleaner");
        else if (kind === "battery") hide = isOff("home_battery");

        if (kind === "battery" && !hide) {
          if (compactBattery) {
            card.setAttribute("data-slim-battery-compact", "1");
          } else {
            card.removeAttribute("data-slim-battery-compact");
          }
          var modeList = card.querySelector('[class*="mode-list--"]');
          if (modeList) setHidden(modeList, compactBattery);
        }

        setHidden(card, hide);
        if (!hide) {
          topVisible++;
          visibleTopKinds.push(kind);
        }
      }
      if (topVisible === 1 && visibleTopKinds[0] === "battery" && compactBattery) {
        soleBatteryCompact = true;
      }
    }

    var bottomVisible = 0;
    if (bottomRow) {
      var bottomCards = Array.prototype.slice.call(bottomRow.children || []);
      for (var j = 0; j < bottomCards.length; j++) {
        var bCard = bottomCards[j];
        var bKind = classifyBottomCard(bCard);
        bCard.setAttribute("data-slim-card", bKind);

        var bHide = false;
        if (bKind === "boot_boost") bHide = isOff("home_boot_boost");
        else if (bKind === "driver") bHide = isOff("home_driver");

        setHidden(bCard, bHide);
        if (!bHide) bottomVisible++;
      }
    }

    content.setAttribute("data-slim-top-count", String(topVisible));
    content.setAttribute("data-slim-bottom-count", String(bottomVisible));
    if (soleBatteryCompact) {
      content.setAttribute("data-slim-top-compact-banner", "1");
    } else {
      content.removeAttribute("data-slim-top-compact-banner");
    }
  }

  function applyToolsNav() {
    var nav = document.querySelector('[class*="setting-container-nav--"]');
    if (!nav) return;

    var hideMap = {
      show: isOff("tool_display"),
      cleanup: isOff("tool_cleaner"),
      speedup: isOff("tool_boot_boost")
    };

    var groups = Array.prototype.slice.call(nav.querySelectorAll('[class*="nav-group--"]'));
    var lastVisibleGroup = null;
    var activeHidden = false;
    var firstAvailableItem = null;

    for (var i = 0; i < groups.length; i++) {
      var group = groups[i];
      group.removeAttribute("data-slim-last-visible-group");
      var items = Array.prototype.slice.call(
        group.querySelectorAll('[class*="setting-container-nav-item--"]')
      );
      var visibleInGroup = 0;

      for (var j = 0; j < items.length; j++) {
        var item = items[j];
        var val = item.getAttribute("data-value") || "";
        var hide = Boolean(hideMap[val]);
        setHidden(item, hide);

        var cls = item.className || "";
        var isActive = cls.indexOf("active--") !== -1;
        var isDisabled = cls.indexOf("disabled--") !== -1;

        if (hide) {
          if (isActive) activeHidden = true;
        } else {
          visibleInGroup++;
          if (!firstAvailableItem && !isDisabled) {
            firstAvailableItem = item;
          }
        }
      }

      var hideGroup = visibleInGroup === 0;
      setHidden(group, hideGroup);
      if (!hideGroup) {
        lastVisibleGroup = group;
      }
    }

    if (lastVisibleGroup) {
      lastVisibleGroup.setAttribute("data-slim-last-visible-group", "1");
    }

    // 若之前选中的 Tab 恰好被隐藏，自动平滑切到第一个可用入口，绝不卡在空白/已隐藏页
    if (activeHidden && firstAvailableItem && typeof firstAvailableItem.click === "function") {
      firstAvailableItem.click();
    }
  }

  var rafPending = false;
  function scheduleApply() {
    if (rafPending) return;
    rafPending = true;
    window.requestAnimationFrame(function () {
      rafPending = false;
      try {
        applyHeaderActions();
        applySidebar();
        applyHomeLayout();
        applyToolsNav();
      } catch (err) {
        if (window.console && console.warn) {
          console.warn("[MiPCM-Slimmer] layout sync warning:", err);
        }
      }
    });
  }

  function boot() {
    scheduleApply();
    var target = document.getElementById("root") || document.body;
    if (target && window.MutationObserver) {
      var observer = new MutationObserver(scheduleApply);
      observer.observe(target, { childList: true, subtree: true });
    }
    window.addEventListener("hashchange", scheduleApply);
    window.addEventListener("popstate", scheduleApply);
    window.addEventListener("resize", scheduleApply);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot, { once: true });
  } else {
    boot();
  }
})();
