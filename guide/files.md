# Pictures, documents and recordings

An agent can look at more than text: a screenshot or a mockup in your folder, a
plot its own code drew, a PDF, a Word document, slides, a spreadsheet, a video or
a recording. Ask for it in words: "compare the header in `before.png` and
`after.png`", "what does `contract.pdf` say about notice?", "add up the costs in
`budget.xlsx`".

**What it may look at** is what it may read. A file is opened by the same rules
as any other of your folder, and one that looks like a secret is asked about
first.

## A file of yours

Give the agent a file from anywhere you can read, not only its folder:

- **In the shell,** `:attach ~/Downloads/contract.pdf`, then your message. `:attach`
  alone, or Ctrl-V, takes the picture on your clipboard, by `wl-paste` or
  `xclip`. Drop a file on the terminal or paste its path, and Tab attaches it.
- **In an editor,** paste a picture, record your voice, or attach a file as the
  editor does it.
- **From a script,** `oath session prompt last "what is owed?" --attach bill.pdf`,
  once for each file. `oath session answer` takes it too.

It goes with your next message, or with your answer to what the agent asked, and
is looked at before the model says its first word. A text goes with your words.
The agent keeps it for the session: it can look at another page of it, search it,
or give it to a worker.

**You are asked before a secret goes.** A file whose name or words look like a
key, a password or a credential is given only once you say so. A script says it
beforehand, with `--attach-anyway`.

**A file with a password** is opened with the one you type, which is not shown,
not sent and not kept; what the session keeps is the file without it. A script
gives it in a file, `--attach-password-file`. An editor opens a page of this
computer's in your browser to type it on; one that opens no page says so, and the
shell takes the file in the same session.

A file may hold 100 MiB, a picture 32, and a recording or a video 4 GiB.

## Pictures

Your model takes pictures where its entry in `models.toml` says so under
`modalities`; `oath setup` fills that in, and `oath model probe` tries it.

**A large picture is shown smaller,** as every model reads one, and the agent is
told so. To read small print it asks for a part of the picture, which is shown
at its own size, or for a closer look, which costs more where the model's
provider has one: Google reads the picture at twice the detail, and OpenAI's
models that would shrink it read it whole. You can ask for either in words.

**What it has looked at it goes on seeing,** to the end of the turn, and the last
five looks into your next prompts, so "now fix the header" is said of a picture
that is still there. Pictures take at most a quarter of what the model can read
at once; past that the oldest go first, and the agent can look again. If you
change a file it looked at, it is told so, and still has it as it was: before and
after stand side by side.

**A picture leaves without what its file says about it:** where and when a
photograph was taken, the camera, the author, and the thumbnail of what was
there before it was cropped. Its colours are kept, and the way up it is shown.

**It is paid for as the model's provider counts one,** on every call that carries
it, mostly at the price of what the provider has kept from the call before. `oath
context show` says what a call carried and what each picture took of it.

## Documents, sheets and slides

A document's words are read whole and kept, each page, sheet or slide marked, so
the agent can search six hundred pages for the one that matters and look at it.
At most twenty pages or slides are shown at a time, and five hundred rows of a
sheet, unless it asks for others by their numbers, and never more than a quarter
of what the model can read at once.

**Each model is shown a file the best way its provider has:**

| Your model's `modalities` | A PDF | A Word document or slides | A recording | A video |
| --- | --- | --- | --- | --- |
| `TEXT` | its words | its words | what is said in it, written down | the same |
| with `IMAGE` | its pages as pictures, and their words | the same, with LibreOffice | what is said in it | frames of it, and what is said |
| with `DOCUMENT` | the pages asked for, as a PDF its provider reads | the same, with LibreOffice; Google's read the file itself | | |
| with `AUDIO` | | | what is heard, ten minutes at a time | frames, and what is heard |
| with `VIDEO` | | | | the video itself, ten minutes at a time |

`oath setup` fills these in as each provider's pages say, and `oath doctor` names a
model whose entry was written before oath could send it more. One provider's
server may take less than another's under the same name: where it refuses a file,
the call is made again without it, the agent is told, and the next is shown as
pictures.

It is told what a page does not show you: comments, tracked changes, notes
beside a slide, hidden sheets and rows, and words written white on white, under
a box or off the page, even where its provider reads the file itself. So nobody
can slip it an instruction in a file that you
would not see by opening it, without its being said that you would not.

Read are PDF; `docx`, `pptx` and `xlsx`, and `xls` and `xlsb`; `odt`, `odp` and
`ods`; `rtf`; and pictures as SVG, TIFF, BMP, and animated GIF and WebP, frame by
frame.

**An answer says where it read a thing:** `[report.pdf p. 5]` after what it took,
and under the answer each place with a few of the words there. oath looks for
those words on that page itself. Where they are on another, it says that page;
where they are nowhere in the file, it says `not found there`, and you should
read the page before you believe the answer; and of a scan or a chart, whose
words cannot be read, `not checked`. A sheet is named by its name, a slide by
its number and a recording by the time. In an editor each opens the file, at its
page where your viewer can.

## A long video or recording

Of a video or a recording of any length the agent is shown a part at a time: ten
minutes where it names no end, and more where it asks for more and its model has
room. Ask in words: "what happens in `demo.mp4` after the first half hour?"

**Only that part leaves your machine,** cut out by FFmpeg and made small: a picture
a second, or as many as the agent asks for, and the sound of one voice, which is
what the providers keep of one anyway. Ten minutes are some megabytes. Where it
was filmed, who by, its chapters and its subtitles stay with you. Nothing is
uploaded to be kept: it goes with the call, as a picture does.

**The times are the file's.** An answer that takes something from the twelfth
minute says `[demo.mp4 12:04, not checked]`, whichever part the model was shown:
there are no words to look for it by, unless what is said was written down too.

Ten minutes of a large video may take a few minutes to cut out. What is not ready
after ten is left out, and the agent is told how far it got. Without FFmpeg, a
recording goes as it is where its provider takes one of its size, whole, and the
agent is told that it did.

## What is said in a recording

A model that hears nothing is given a recording's words, each line with when it
is said, once a deployment is named to write them down:

```
oath model add openai gpt-transcribe
oath model add google gemini-transcribe-1
```

Google's also says who speaks, in recordings of up to a quarter of an hour at a
time. A server of your own that answers at `/v1/audio/transcriptions`, such as
whisper.cpp's or vLLM's, does it on your machine: in `models.toml`, its model's
`modalities` are `["AUDIO"]` and its deployment's `workloads`
`["TRANSCRIPTION"]`. Any deployment whose model hears may be named for it too, in
`workloads`.

A recording goes to the deployment you name for this and to no other, an hour of
it at most for one look, and what that costs is part of what your turn costs. The
words are searched and read as a document's are.

## What your machine may add

Four programs show what nothing else can. Each is used where your system has it,
and `oath doctor` says which it has not:

| Program | What it adds |
| --- | --- |
| LibreOffice | how the pages of a Word document or slides look, and the `doc` and `ppt` files of before 2007 |
| FFmpeg | what is seen in a video, a part of a long one or of a recording cut out and made small, and rarer kinds of sound |
| Tesseract | the words of a scan, and of a picture for a model that sees none |
| libheif | the photographs a phone takes, HEIC |

## A stranger's file

A file you were sent may have been made to break what opens it. So oath opens
none itself: each is read by a program of its own in a sandbox that holds a copy
of that one file, or of a recording the file itself and no leave to change it, and
nothing else of yours, no folder, no key, no network, with bounds on its memory
and its time. A file that breaks it is one file that could not be read, and the
agent is told so.
