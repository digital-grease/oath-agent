function (x, y) {
  let at = document.elementFromPoint(x, y);
  while (at?.shadowRoot?.elementFromPoint(x, y) && at.shadowRoot.elementFromPoint(x, y) !== at) {
    at = at.shadowRoot.elementFromPoint(x, y);
  }
  const shape = at ? getComputedStyle(at).cursor : "default";
  if (shape !== "auto") return shape;
  const words = at?.matches?.("input:not([type=button],[type=submit],[type=checkbox],[type=radio]), textarea");
  return words || at?.isContentEditable ? "text" : at?.closest?.("a[href]") ? "pointer" : "default";
}
