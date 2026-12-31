// Makes a film of the pictures it is handed, in a page of the host's own that no other reaches.
// WIDTH and HEIGHT are the film's.
(() => {
  const canvas = document.createElement("canvas");
  canvas.width = WIDTH;
  canvas.height = HEIGHT;
  const drawn = canvas.getContext("2d");
  drawn.fillStyle = "#fff";
  drawn.fillRect(0, 0, WIDTH, HEIGHT);
  const stream = canvas.captureStream(0);
  const track = stream.getVideoTracks()[0];
  const kind = ["video/webm;codecs=vp9", "video/webm;codecs=vp8", "video/webm"].find((kind) =>
    MediaRecorder.isTypeSupported(kind),
  );
  const recorder = new MediaRecorder(stream, { mimeType: kind, videoBitsPerSecond: 2_500_000 });
  const parts = [];
  recorder.ondataavailable = (event) => event.data.size && parts.push(event.data);
  recorder.start(1000);
  let last = Promise.resolve();
  let film = null;
  globalThis.frame = (jpeg) => {
    last = last.then(async () => {
      const bytes = Uint8Array.from(atob(jpeg), (sign) => sign.charCodeAt(0));
      const picture = await createImageBitmap(new Blob([bytes], { type: "image/jpeg" }));
      const scale = Math.min(WIDTH / picture.width, HEIGHT / picture.height);
      drawn.fillRect(0, 0, WIDTH, HEIGHT);
      drawn.drawImage(picture, 0, 0, picture.width * scale, picture.height * scale);
      picture.close();
      track.requestFrame();
    });
  };
  // The last picture stays for as long as it was there to be seen.
  globalThis.stop = async () => {
    await last;
    track.requestFrame();
    await new Promise((done) => setTimeout(done, 300));
    await new Promise((done) => {
      recorder.onstop = done;
      recorder.stop();
    });
    film = new Blob(parts, { type: "video/webm" });
    return film.size;
  };
  globalThis.part = (from, size) =>
    new Promise((done) => {
      const reader = new FileReader();
      reader.onload = () => done(reader.result.slice(reader.result.indexOf(",") + 1));
      reader.readAsDataURL(film.slice(from, from + size));
    });
})();
