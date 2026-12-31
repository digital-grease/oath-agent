function (value) {
  const told = () => {
    this.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    this.dispatchEvent(new Event("change", { bubbles: true }));
    return { how: "done" };
  };
  const no = (why) => ({ how: "no", why });
  if (this.disabled || this.getAttribute("aria-disabled") === "true") return no("it is disabled");
  const kind = (this.type ?? "").toLowerCase();
  if (this instanceof HTMLSelectElement) {
    if (typeof value === "boolean") return no("it takes one of its options");
    const options = [...this.options];
    const plain = (text) => text.trim().replace(/\s+/g, " ").toLowerCase();
    // By its words first, which are all that anybody reads there.
    const found = options.find((o) => plain(o.label || o.text) === plain(value))
      ?? options.find((o) => o.value === value);
    if (!found) {
      const there = options.slice(0, 40).map((o) => JSON.stringify((o.label || o.text).trim()));
      return no(`it has no option ${JSON.stringify(value)}; its options are ${there.join(", ")}`);
    }
    if (found.disabled) return no("that option is disabled");
    this.focus();
    found.selected = true;
    return told();
  }
  const role = this.getAttribute("role");
  const ticks = kind === "checkbox" || kind === "radio"
    || ["checkbox", "radio", "switch", "menuitemcheckbox"].includes(role);
  if (ticks) {
    if (typeof value !== "boolean") return no("it takes true or false");
    const now = this.checked ?? this.getAttribute("aria-checked") === "true";
    if (now === value) return { how: "done" };
    if (kind === "radio" && !value) return no("one of its group is always chosen: choose another");
    return { how: "press" };
  }
  if (typeof value === "boolean") return no("it takes words, not true or false");
  if (kind === "file") return no("it takes a file: use file_upload");
  if (this.readOnly) return no("it can be read and not changed");
  const set = ["color", "date", "datetime-local", "month", "range", "time", "week"].includes(kind);
  if (set) {
    this.focus();
    this.value = value;
    if (this.value !== value && kind !== "range") {
      const how = { date: "2026-01-31", time: "13:05", month: "2026-01", week: "2026-W05",
        "datetime-local": "2026-01-31T13:05", color: "#ff8800" }[kind];
      return no(`it is written as ${how}`);
    }
    return told();
  }
  if (this instanceof HTMLInputElement || this instanceof HTMLTextAreaElement) {
    this.focus();
    this.select();
    return { how: "write" };
  }
  const editable = this.isContentEditable ? this : this.querySelector("[contenteditable]");
  if (editable) {
    editable.focus();
    getSelection().selectAllChildren(editable);
    return { how: "write" };
  }
  return no("nothing is filled in there");
}
