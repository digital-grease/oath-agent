function (chosen) {
  let at = document.activeElement;
  while (at?.shadowRoot?.activeElement || (at instanceof HTMLIFrameElement && at.contentDocument?.activeElement)) {
    at = at.shadowRoot?.activeElement ?? at.contentDocument.activeElement;
  }
  if (!(at instanceof (at?.ownerDocument.defaultView ?? window).HTMLSelectElement) || at.multiple || at.size > 1) return null;
  if (chosen !== null) {
    const option = at.options[chosen];
    if (!option || option.disabled) return null;
    at.selectedIndex = chosen;
    at.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    at.dispatchEvent(new Event("change", { bubbles: true }));
    return null;
  }
  const { left, top, bottom, width } = at.getBoundingClientRect();
  const whole = Math.round;
  return {
    left: whole(left), top: whole(top), bottom: whole(bottom), width: whole(width),
    options: [...at.options].slice(0, 1000).map((o) => ({
      words: (o.label || o.text).trim().slice(0, 200), disabled: o.disabled, chosen: o.selected,
    })),
  };
}
