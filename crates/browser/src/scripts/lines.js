// Tells the host of a line a page would keep open, through which it could send with nobody seeing
// what, by the name it is `called`. Where the host `holds` them all, none is opened until it says that
// one to there may be. Else it is in a browser of the agent's own pages, which open what they like,
// and a page of the web beside them opens one to its own host alone. `maker` is the host of whoever
// made what has no address to say it by.
(called, holds, maker) => {
  const told = globalThis[called];
  const named = new Set();
  for (const name of Object.getOwnPropertyNames(globalThis)) {
    if (name !== called && !name.startsWith(called + "$")) continue;
    if (name !== called) named.add(name.slice(called.length + 1));
    delete globalThis[name];
  }
  // As these are now: a page may put others in their place.
  const bare = Function.prototype.bind.bind(Function.prototype.call);
  const part = (name) => bare(Object.getOwnPropertyDescriptor(URL.prototype, name).get);
  const [host, hostname, origin] = ["host", "hostname", "origin"].map(part);
  const [has, exec] = [bare(Set.prototype.has), bare(RegExp.prototype.exec)];
  const [Address, text, construct] = [URL, String, Reflect.construct];
  const nameOf = (address) => {
    try {
      const its = origin(new Address(address));
      // What the agent loaded into its browser is its own.
      return exec(/^chrome-extension:/, its) ? "localhost" : hostname(new Address(its));
    } catch {
      return "";
    }
  };
  const isHere = (name) =>
    exec(/^(localhost|.+\.localhost|127\.\d+\.\d+\.\d+|\[::1?\]|0\.0\.0\.0)\.?$/, name) !== null;
  // A worker has no address before it begins, and dies of being asked for it: whoever made it is known.
  const place = globalThis.document && globalThis.location;
  const around = place?.ancestorOrigins ?? [];
  const own = place
    ? nameOf(place.href) || nameOf(globalThis.origin) || (around.length ? nameOf(around[0]) : maker)
    : maker;
  const lets = (to) =>
    holds ? has(named, host(to)) : isHere(own) || (own !== "" && hostname(to) === own);
  for (const name of ["WebSocket", "WebSocketStream", "WebTransport"]) {
    const real = globalThis[name];
    if (!real) continue;
    const held = new Proxy(real, {
      construct(of, [address, ...rest], as) {
        let to;
        try {
          to = new Address(address, globalThis.location?.href);
        } catch {
          return construct(of, [address, ...rest], as);
        }
        // Read once: what it is judged by is what is opened.
        const there = text(to);
        if (lets(to)) return construct(of, [there, ...rest], as);
        told?.(there);
        const nowhere = name === "WebTransport" ? "https://line.invalid/" : "wss://line.invalid/";
        return construct(of, [nowhere, ...rest], as);
      },
    });
    globalThis[name] = held;
    Object.defineProperty(real.prototype, "constructor", {
      value: held,
      writable: true,
      configurable: true,
    });
  }
  if (!holds) return;
  // A call goes from one browser to another, by whatever machine the page names.
  for (const name of ["RTCPeerConnection", "webkitRTCPeerConnection"]) {
    if (!globalThis[name]) continue;
    globalThis[name] = function () {
      throw new DOMException("no calls are made here", "NotAllowedError");
    };
  }
  if (globalThis.ServiceWorkerContainer) {
    ServiceWorkerContainer.prototype.register = async () => {
      throw new DOMException("no background script runs here", "NotAllowedError");
    };
  }
}
