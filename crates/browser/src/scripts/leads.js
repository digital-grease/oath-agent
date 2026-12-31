function () {
  const link = this.closest ? this.closest("a[href], area[href]") : null;
  const within = link || (this.querySelector ? this.querySelector("a[href]") : null);
  return within ? within.href : "";
}
