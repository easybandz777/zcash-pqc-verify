"""A one-page printable review of the reproducible evidence, using built-in PDF fonts."""

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen.canvas import Canvas


def render_brief(dest, evidence):
    page = Canvas(str(dest), pagesize=letter, invariant=1, pageCompression=0)
    page.setTitle("Zcash post-quantum conformance | ZCG 690")
    page.setAuthor("QUANT LAB USA INC")
    page.setCreator("zcash-pqc-verify")
    page.setSubject("Pinned codec results, dependency provenance and review limits")
    width, height = letter
    ink, teal, faint, muted = "#112F38", "#007465", "#D3DEDB", "#45616A"
    amber, paper = "#F9BB47", "#F7F9F7"
    bold, sans, mono = "Helvetica-Bold", "Helvetica", "Courier"

    def rect(x, top, w, h, fill):
        page.setFillColor(HexColor(fill))
        page.rect(x, height - top - h, w, h, stroke=0, fill=1)

    def text(x, top, value, size=10, face=sans, color=ink, limit=570):
        if x + page.stringWidth(value, face, size) > limit + 0.1:
            raise ValueError(f"Brief line too wide: {value}")
        page.setFillColor(HexColor(color))
        page.setFont(face, size)
        page.drawString(x, height - top, value)

    def link(x, top, label, url):
        text(x, top, label, 9, bold, teal)
        length = page.stringWidth(label, bold, 9)
        page.linkURL(url, (x, height - top - 3, x + length, height - top + 10), relative=0)
        rect(x, top + 2, length, 0.55, teal)

    def heading(top, number, title):
        text(42, top, number, 11, "Courier-Bold", teal)
        text(69, top, title, 15, bold)

    counts = evidence["codec"]
    left, right = evidence["graphs"]
    audit = evidence["inventory"]
    version = evidence["version"]
    sha = evidence["sha256"]["manifest.json"]
    base = "https://github.com/zcash/librustzcash/blob/" + evidence["librustzcash"] + "/"
    rect(0, 0, width, 134, ink)
    rect(42, 27, 6, 13, amber)
    text(56, 37, "ZCG 690    /    ENGINEERING REVIEW", 9, bold, amber)
    text(450, 37, f"v{version}   /   MIT", 9, mono, "#D7E9E2")
    text(42, 78, "Zcash post-quantum conformance", 29, bold, "#FFFFFF")
    text(
        42,
        104,
        "Pinned Rust codecs, reproducible dependency paths and a source review inventory.",
        12,
        sans,
        "#D7E9E2",
    )

    heading(166, "01", "Where a negative case fails matters")
    text(
        42,
        187,
        f"All {counts['wire']} wire cases matched the expected behavior at librustzcash {left['commit']}. "
        f"{counts['offline']} local model cases also passed.",
        10,
    )
    text(
        42,
        202,
        "Four wire inputs decode successfully. Replay fails if a rejection moves to a different stage or changes error variant.",
        10,
    )
    rows = [
        (
            "Parser rejection",
            counts["parse"],
            "Receiver length, F4Jumble, padding, duplicates and PCZT canonicality",
        ),
        (
            "ZIP 48 body check",
            counts["threshold"],
            "PCZT parses. The upstream threshold check rejects 1 and 21 keys.",
        ),
        (
            "Local payment rule",
            counts["policy"],
            "Both address decoders preserve scheme bytes 0 and 2. Local policy rejects them.",
        ),
    ]
    for i, (label, number, note) in enumerate(rows):
        y = 229 + i * 27
        rect(42, y - 12, 3, 16, [teal, "#4B7496", "#C68316"][i])
        text(53, y, str(number), 12, bold)
        text(78, y, label, 10, bold, ink, 182)
        text(186, y, note, 9.5)
    link(
        42,
        308,
        "Address scheme semantics",
        base + "components/zcash_address/src/kind/unified/pq.rs#L21-L27",
    )
    link(198, 308, "PCZT v3 decoding", base + "pczt/src/v3.rs#L198-L238")
    link(
        323, 308, "Threshold body rules", base + "zcash_transparent/src/bundle/pq/threshold.rs#L208-L232"
    )
    rect(42, 325, 528, 1, faint)

    heading(353, "02", "Which dependencies bring in a second version?")
    text(
        42,
        375,
        f"Both CBOMs passed CycloneDX 1.6 validation. Among shared cryptographic crates, "
        f"{evidence['same']} matched and {evidence['drift']} differed.",
        10,
    )
    rect(42, 388, 528, 74, paper)
    for x, label in [(51, "SNAPSHOT"), (251, "PACKAGES"), (334, "EDGES"), (405, "DUPLICATE CRATES")]:
        text(x, 404, label, 8, bold, muted)
    for i, graph in enumerate((left, right)):
        y = 426 + 21 * i
        text(51, y, graph["name"] + " @ " + graph["commit"], 10, mono)
        text(251, y, f"{graph['packages']:,}", 10, bold)
        text(334, y, f"{graph['edges']:,}", 10, bold)
        text(405, y, ", ".join(graph["duplicates"]), 10, mono)
    text(42, 483, "Two paths to SHA-3 in librustzcash", 10, bold)
    for i, path in enumerate(evidence["sha3_paths"]):
        text(42, 502 + 15 * i, path.replace(" → ", "  >  "), 9, mono, teal)
    text(
        42,
        538,
        "The lockfile records resolved dependencies, including optional and development code. Runtime usage may differ.",
        9.6,
        sans,
        muted,
    )
    rect(42, 554, 528, 1, faint)

    heading(581, "03", "What can a reviewer confirm in source?")
    text(
        42,
        602,
        f"The Rust AST inventory selected {audit['candidates']} declarations in {audit['files']} files. Names and documentation can also match public types.",
        10,
    )
    text(
        42,
        618,
        "In PCZT, SecretKeyBytes has a ZeroizeOnDrop marker, calls zeroize in Drop and prints a literal in Debug.",
        10,
    )
    link(42, 638, "Inspect the implementation", base + "pczt/src/common.rs#L584-L610")
    text(
        182,
        638,
        "These observations do not establish timing behavior or complete memory erasure.",
        9.5,
        sans,
        muted,
    )

    rect(42, 657, 528, 72, ink)
    text(54, 675, "REPRODUCE THE FIXED CORPUS", 8, bold, amber)
    text(
        54,
        693,
        "cargo run --locked -p zcash-pqc-kat-upstream -- replay corpus/negative/manifest.json",
        9.5,
        mono,
        "#FFFFFF",
    )
    text(54, 715, "Manifest SHA-256  " + sha, 9, mono, "#D7E9E2")
    text(
        42,
        748,
        "External prototype. No consensus execution, signature verification or fuzz campaign. No upstream changes required.",
        9.4,
        sans,
        muted,
    )
    link(
        42,
        767,
        "github.com/easybandz777/zcash-pqc-verify",
        "https://github.com/easybandz777/zcash-pqc-verify",
    )
    text(439, 767, "QUANT LAB USA INC    /    1", 9, bold, muted)
    page.showPage()
    page.save()
