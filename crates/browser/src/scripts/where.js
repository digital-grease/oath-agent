function (which, across, down) {
  const box = this.getClientRects()[which] ?? this.getBoundingClientRect();
  const x = box.left + box.width * across, y = box.top + box.height * down;
  const root = this.getRootNode();
  const hit = (root.elementFromPoint ? root : document).elementFromPoint(x, y);
  if (!hit || hit === this || this.contains(hit) || hit.contains(this)) return {};
  for (let n = hit; n; n = n.parentNode ?? n.host) if (n === this) return {};
  if (this.labels && [...this.labels].some((label) => label.contains(hit))) return {};
  if (hit.control === this || hit.closest?.("label")?.control === this) return {};
  if (hit.shadowRoot?.contains(this)) return {};
  const named = hit.closest("[id],[role],[aria-label],dialog") ?? hit;
  const words = (named.getAttribute("aria-label") || named.innerText || "").trim().slice(0, 80);
  const what = named.getAttribute("role") || named.tagName.toLowerCase();
  return { over: words ? `${what} "${words}"` : `${what}${named.id ? "#" + named.id : ""}` };
}
