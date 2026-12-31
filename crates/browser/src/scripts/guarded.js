function () {
  const kinds =
    'input[type=password], input[autocomplete*="cc-number"], input[autocomplete*="cc-csc"], ' +
    'input[autocomplete*="cc-exp"], input[autocomplete*="password"]';
  const filled = (root) =>
    [...root.querySelectorAll(kinds)].some((field) => field.value) ||
    [...root.querySelectorAll("*")].some((at) => at.shadowRoot && filled(at.shadowRoot));
  return filled(document);
}
