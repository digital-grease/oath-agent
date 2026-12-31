function () {
  const kind = (this.type ?? "").toLowerCase();
  if (kind === "password") return "•".repeat(this.value.length);
  if (kind === "checkbox" || kind === "radio") return this.checked ? "ticked" : "not ticked";
  if (this instanceof HTMLSelectElement) return [...this.selectedOptions].map((o) => o.text.trim()).join(", ");
  return this.value ?? this.innerText ?? null;
}
