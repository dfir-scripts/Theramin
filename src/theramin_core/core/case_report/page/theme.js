(function () {
  // theramin's light/dark theme: the choice saved in this browser, else dark. In <head>, so the page never
  // shows in the other theme first. Any .theme-toggle button switches it. The case server allows this script by its hash.
  var KEY = "theramin-theme", root = document.documentElement, theme = null;
  try { theme = localStorage.getItem(KEY); } catch (e) { /* storage unavailable */ }
  if (theme !== "light" && theme !== "dark") theme = "dark";
  root.setAttribute("data-theme", theme);
  function sync() {
    var light = root.getAttribute("data-theme") === "light";
    var buttons = document.querySelectorAll(".theme-toggle");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].textContent = light ? "☀" : "☾";
      buttons[i].title = light ? "Switch to the dark theme" : "Switch to the light theme";
      buttons[i].setAttribute("aria-pressed", light ? "true" : "false");
    }
  }
  document.addEventListener("click", function (e) {
    var b = e.target && e.target.closest ? e.target.closest(".theme-toggle") : null;
    if (!b) return;
    var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem(KEY, next); } catch (e2) { /* storage unavailable: lasts until the page is closed */ }
    sync();
  });
  document.addEventListener("DOMContentLoaded", sync);
})();
(function () {
  // A request in progress: the pointer shows progress and a bar runs along the top of the page (html.busy, theme.css)
  // while a link or form loads the next page, or while one of the page's own requests (fetch) is out. After 150 ms,
  // so a quick request doesn't flicker. Downloads (download, .csv) and new tabs leave the page as it is. A page that
  // waits between requests (Ask AI polling) holds it with window.thBusy(true) ... thBusy(false).
  var root = document.documentElement, n = 0, timer = 0;
  function busy(on) {
    n = Math.max(0, n + (on ? 1 : -1));
    clearTimeout(timer);
    if (n) timer = setTimeout(function () { root.classList.add("busy"); }, 150);
    else root.classList.remove("busy");
  }
  window.thBusy = busy;
  if (window.fetch) {
    var plain = window.fetch;
    window.fetch = function () {
      busy(true);
      var p = plain.apply(this, arguments), done = function () { busy(false); };
      p.then(done, done);
      return p;
    };
  }
  function leaves(url, target) {
    if (target && target !== "_self") return false;
    var u;
    try { u = new URL(url, location.href); } catch (e) { return false; }
    if (u.origin !== location.origin || /\/download$|\.csv$/.test(u.pathname)) return false;
    return !(u.hash && u.pathname === location.pathname && u.search === location.search);   // a jump within the page
  }
  // Checked once the event is over, so a page's own handler that takes the click or the submit (preventDefault) wins.
  document.addEventListener("click", function (e) {
    var a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || a.hasAttribute("download")) return;
    setTimeout(function () { if (!e.defaultPrevented && leaves(a.href, a.target)) busy(true); }, 0);
  });
  document.addEventListener("submit", function (e) {
    var f = e.target, s = e.submitter;
    setTimeout(function () {
      if (!e.defaultPrevented && leaves((s && s.formAction) || f.action, (s && s.formTarget) || f.target)) busy(true);
    }, 0);
  });
  // Back to this page from the browser's cache: nothing is loading any more.
  window.addEventListener("pageshow", function () { n = 0; clearTimeout(timer); root.classList.remove("busy"); });
})();
