# aicheck

Look for AI-generation provenance signals in image files. Reads JPEG, PNG and
WebP and reports the metadata that says an image was made or edited by an AI
tool. Local and read-only: no uploads, no modifications.

## Usage

```sh
python3 aicheck.py photo.jpg
python3 aicheck.py *.png --json
```

Example output:

```
firefly-export.jpg
  [signal] XMP packet mentions "adobe firefly"
  [signal] C2PA content credentials manifest (JPEG APP11/JUMBF)
  2 signal(s) found.

note: no signals found does not mean the image is real - metadata can be
stripped and invisible watermarks (e.g. SynthID) are not detectable by this tool.
```

Exit codes: `0` no signals, `1` at least one signal, `2` file or usage problem.

## What it reads

- **C2PA content credentials** - the industry manifest that tools like Adobe
  Firefly embed: JPEG APP11/JUMBF segments, PNG `caBX` chunks, and XMP packets
  that reference C2PA.
- **Declared synthetic media** - XMP fields carrying the IPTC digital source
  type `trainedAlgorithmicMedia`, the formal "this is AI-generated" declaration.
- **EXIF software tags** - Make, Software, Artist and ImageDescription fields
  naming a known generator (Midjourney, DALL-E, Stable Diffusion, Firefly,
  Ideogram, ComfyUI and others).
- **PNG text chunks** - `tEXt`/`zTXt`/`iTXt` entries such as Stable
  Diffusion's `parameters` block, which holds the prompt and sampler settings.
- **JPEG comments** - COM segments left by some generators.

## Honest limits - read this before trusting a result

This tool only sees **metadata**. That cuts both ways:

- **No signals does not mean the image is real.** Most AI images carry no
  C2PA manifest, metadata is trivially stripped (many social platforms strip
  it on upload), and **invisible watermarks such as Google's SynthID leave no
  metadata at all and cannot be detected by this tool.**
- **Signals can be forged or survive edits.** Anyone can write an EXIF field,
  and a real photo run through an AI editor can keep its camera tags.

Treat a "signals found" result as a strong lead and a clean result as no
information. For a real investigation, combine this with source verification
and reverse image search. Intended for checking images you received or
publish, within the law and the platform's terms.

## License

MIT. See LICENSE.
