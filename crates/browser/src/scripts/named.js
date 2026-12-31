function () {
  const at = this.closest ? this : this.parentElement;
  if (!at) return "the page";
  const named = at.closest("[id],[role],[aria-label],dialog") ?? at;
  const words = (named.getAttribute("aria-label") || named.innerText || "").trim().slice(0, 80);
  const what = named.getAttribute("role") || named.tagName.toLowerCase();
  return words ? `${what} "${words}"` : `${what}${named.id ? "#" + named.id : ""}`;
}
