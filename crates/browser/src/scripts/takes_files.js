// The element that takes files for this one: itself, the one it is the label of, or one inside it.
function () {
  let at = this;
  if (at instanceof HTMLLabelElement && at.control) at = at.control;
  const takes = (one) => one instanceof HTMLInputElement && one.type === "file";
  if (!takes(at)) at = at.querySelector?.("input[type=file]") ?? null;
  return at && !at.disabled ? at : null;
}
