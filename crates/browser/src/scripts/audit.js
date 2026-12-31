// What keeps people from using the page, as far as it can be told from the page itself: each with
// how grave it is, where, and what.
function () {
  const found = [];
  const shown = (at) => {
    const box = at.getBoundingClientRect();
    const style = getComputedStyle(at);
    return box.width > 0 && box.height > 0 && style.visibility !== "hidden" && !at.closest("[aria-hidden=true]");
  };
  const where = (at) => {
    const parts = [];
    for (let n = at; n && n.nodeType === 1 && parts.length < 4; n = n.parentElement) {
      if (n.id) { parts.unshift(`${n.localName}#${n.id}`); break; }
      const like = n.parentElement ? [...n.parentElement.children].filter((o) => o.localName === n.localName) : [n];
      parts.unshift(like.length > 1 ? `${n.localName}:nth-of-type(${like.indexOf(n) + 1})` : n.localName);
    }
    return parts.join(" > ");
  };
  const say = (grave, rule, what, at) => {
    if (found.length < 300) found.push({ grave, rule, what, at: at ? where(at) : "" });
  };
  const words = (at) => (at.innerText || "").trim();
  const byIds = (at, name) => (at.getAttribute(name) || "").split(/\s+/).map((id) => id && document.getElementById(id))
    .filter(Boolean).map(words).join(" ").trim();
  const named = (at) => at.getAttribute("aria-label")?.trim() || byIds(at, "aria-labelledby") || at.title?.trim();
  const every = (which) => [...document.querySelectorAll(which)].filter(shown);

  if (top === window) {
    if (!document.title.trim()) say(2, "no title", "the page has no title");
    if (!document.documentElement.lang) say(2, "no language", "<html> says no lang, so it is read aloud in the wrong one");
    const view = document.querySelector("meta[name=viewport]")?.content ?? "";
    if (!view) say(2, "no viewport", "no <meta name=viewport>: a phone draws it small, as for a desk");
    if (/user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0)?\b/.test(view)) say(2, "no zoom", "the viewport forbids making it larger");
    const mains = document.querySelectorAll("main, [role=main]").length;
    if (mains !== 1) say(1, "main", mains ? "more than one <main>" : "no <main>, so nobody can go straight to what it is about");
  }
  for (const image of every("img, input[type=image], [role=img]")) {
    if (!image.hasAttribute("alt") && !named(image) && image.getAttribute("role") !== "presentation") {
      say(3, "picture with no words", image.currentSrc ? image.currentSrc.slice(0, 200) : "", image);
    }
    if (image.naturalWidth > 2 * image.clientWidth * devicePixelRatio && image.naturalWidth * image.naturalHeight > 500000) {
      say(1, "picture larger than it is shown", `${image.naturalWidth} by ${image.naturalHeight}, shown ${image.clientWidth} by ${image.clientHeight}`, image);
    }
  }
  for (const field of every("input:not([type=hidden],[type=submit],[type=button],[type=reset],[type=image]), select, textarea")) {
    if (field.labels?.length && [...field.labels].some(words) || named(field)) continue;
    say(3, "field with no label", field.placeholder ? `only a placeholder, "${field.placeholder}", which goes once it is written in` : (field.name || field.type), field);
  }
  for (const at of every("button, a[href], [role=button], [role=link], summary")) {
    const inside = [...at.querySelectorAll("img[alt], svg title, [aria-label]")].some((n) => (n.alt || n.textContent || n.getAttribute("aria-label") || "").trim());
    if (!words(at) && !named(at) && !inside && !at.value) say(3, "nothing to call it by", at.outerHTML.slice(0, 160), at);
    const box = at.getBoundingClientRect();
    const inWords = getComputedStyle(at).display === "inline" && at.parentElement && words(at.parentElement).length > words(at).length;
    if ((box.width < 24 || box.height < 24) && !inWords) say(1, "small to press", `${Math.round(box.width)} by ${Math.round(box.height)}, less than 24 by 24`, at);
  }
  let before = 0;
  for (const heading of every("h1, h2, h3, h4, h5, h6")) {
    const level = Number(heading.localName[1]);
    if (before && level > before + 1) say(1, "headings skip a level", `h${before}, then h${level} "${words(heading).slice(0, 60)}"`, heading);
    before = level;
  }
  if (top === window && !document.querySelector("h1")) say(1, "no first heading", "no <h1>");
  const ids = new Map();
  for (const at of document.querySelectorAll("[id]")) ids.set(at.id, (ids.get(at.id) ?? 0) + 1);
  for (const [id, times] of ids) {
    if (times > 1 && document.querySelector(`label[for="${CSS.escape(id)}"], [aria-labelledby~="${CSS.escape(id)}"], [aria-describedby~="${CSS.escape(id)}"], [href="#${CSS.escape(id)}"]`)) {
      say(2, "one id, several elements", `#${id}, ${times} times, and something goes by it`);
    }
  }
  for (const at of every("[tabindex]")) if (at.tabIndex > 0) say(1, "order of its own", `tabindex ${at.tabIndex}: the keyboard goes here before the rest`, at);
  for (const frame of every("iframe")) if (!named(frame)) say(2, "frame with no title", (frame.src || "").slice(0, 160), frame);
  for (const table of every("table")) {
    if (table.rows.length > 1 && !table.querySelector("th") && table.getAttribute("role") !== "presentation") say(2, "table with no headings", "no <th>", table);
  }
  for (const at of document.querySelectorAll("[aria-hidden=true] :is(a[href], button, input, select, textarea, [tabindex='0'])")) {
    if (at.getClientRects().length && !at.disabled && at.tabIndex >= 0) say(2, "reached and not told of", "within aria-hidden, and the keyboard reaches it", at);
  }
  for (const at of document.querySelectorAll("video[autoplay], audio[autoplay]")) if (!at.muted) say(1, "plays by itself", "with its sound on", at);

  const parts = (colour) => (colour.match(/[\d.]+/g) || []).map(Number);
  const over = (a, b) => { const s = a[3] ?? 1; return [0, 1, 2].map((i) => a[i] * s + b[i] * (1 - s)); };
  const light = (c) => { const [r, g, b] = c.map((v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const seen = new Set();
  const texts = document.createTreeWalker(document.body ?? document.documentElement, NodeFilter.SHOW_TEXT);
  while (texts.nextNode() && seen.size < 3000) {
    const at = texts.currentNode.parentElement;
    if (!at || seen.has(at) || !texts.currentNode.data.trim() || !shown(at)) continue;
    seen.add(at);
    const style = getComputedStyle(at);
    const layers = [];
    let unknown = false;
    for (let n = at; n; n = n.parentElement) {
      const of = getComputedStyle(n);
      if (of.backgroundImage !== "none" || Number(of.opacity) < 1 || of.mixBlendMode !== "normal") { unknown = true; break; }
      const c = parts(of.backgroundColor);
      if (!of.backgroundColor.startsWith("rgb")) { unknown = true; break; }
      if ((c[3] ?? 1) > 0) layers.push(c);
      if ((c[3] ?? 1) >= 1) break;
    }
    if (unknown || !style.color.startsWith("rgb") || at.closest(":disabled, [aria-disabled=true]")) continue;
    const behind = layers.reduceRight((below, layer) => over(layer, below), [255, 255, 255]);
    const [a, b] = [light(over(parts(style.color), behind)), light(behind)];
    const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    const size = parseFloat(style.fontSize);
    const needed = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700) ? 3 : 4.5;
    if (ratio < needed) say(ratio < 3 ? 3 : 2, "faint words", `"${texts.currentNode.data.trim().slice(0, 50)}" at ${ratio.toFixed(2)} to 1, where ${needed} is needed`, at);
  }
  return found;
}
