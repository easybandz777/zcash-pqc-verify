"""Build the offline reviewer page. All data is escaped and all interaction is native HTML."""

from html import escape
from pathlib import Path
from string import Template


def code(text):
    return f"<code>{escape(text)}</code>"


def row(*values):
    return "<tr>" + "".join(f"<td>{escape(str(x))}</td>" for x in values) + "</tr>"


def fold(title, content):
    return f"<details><summary>{escape(title)}</summary>\n<div>{content}</div>\n</details>\n"


def render_review(dest, evidence, cases, diff, audits):
    source = "https://github.com/zcash/librustzcash/blob/" + evidence["librustzcash"] + "/"
    groups = {"parse": [], "threshold": [], "policy": []}
    for record in evidence["wire_observations"]:
        case = cases[record["vector_id"]]
        upstream = record["upstream_result"] or ""
        local = record.get("local_policy_result")
        pattern = f"{upstream} -> {local}" if local else upstream
        group = (
            "parse"
            if record["observed_class"] == "container_decode_error"
            else ("policy" if record["observed_class"] == "local_policy_error" else "threshold")
        )
        ref = (
            "components/zcash_address/src/kind/unified/pq.rs"
            if group == "policy"
            else (case["upstream_reference"] or "")
        )
        groups[group].append(
            f"<article><h3>{escape(case['vector_id'])}</h3><p>{escape(case['description'])}</p>"
            f'<p class="observed">{code(pattern)}</p><p>{code(record["observed_class"])}'
            f' &nbsp; <a href="{source}{escape(ref)}">Pinned source</a></p>'
            f"<pre>{code(case['reproducer_cmd'])}</pre></article>\n"
        )

    stages = ""
    marks = ""
    for key, name, description in [
        ("parse", "Rejected during container decoding", "Five Unified Addresses and five PCZT v3 envelopes"),
        ("threshold", "Rejected by the ZIP 48 key-count check", "PCZT decoding succeeds with n=1 or n=21 keys"),
        (
            "policy",
            "Rejected by the local payment rule",
            "Both zcash_address entry points preserve scheme bytes 0 and 2",
        ),
    ]:
        items = groups[key]
        marks += f'<i class="{key}"></i>' * len(items)
        stages += (
            f'<details class="stage {key}"><summary><b>{len(items)}</b>'
            f"<span>{name}<small>{description}</small></span></summary>"
            f"<div>{''.join(items)}</div></details>\n"
        )

    paths, graph_rows = "", ""
    for graph, side in zip(evidence["graphs"], ("left", "right"), strict=True):
        graph_rows += row(
            graph["name"] + " @ " + graph["commit"][:10],
            graph["packages"],
            f"{graph['edges']:,}",
            ", ".join(graph["duplicates"]),
        )
        for dup in diff[side + "_duplicates"]:
            contents = ""
            for version in dup["versions"]:
                target = dup["name"] + "@" + version
                paths_for_version = [p for p in diff[side + "_paths"] if p.split(" → ")[-1] == target]
                contents += (
                    f"<h3>{escape(target)}</h3><ul>"
                    + "".join(f"<li>{code(p)}</li>" for p in paths_for_version)
                    + "</ul>"
                )
            paths += fold(
                graph["name"] + "  /  " + dup["name"] + "  ·  " + " and ".join(dup["versions"]), contents
            )

    drift = "".join(
        row(d["crate_name"], ", ".join(d["left_versions"]), ", ".join(d["right_versions"]))
        for d in diff["version_drifts"]
    )
    paths += fold(
        f"All {evidence['drift']} version differences",
        "<table><thead><tr><th>Crate</th>"
        "<th>librustzcash</th><th>Zebra</th></tr></thead><tbody>" + drift + "</tbody></table>",
    )

    sources = ""
    for crate, data in audits.items():
        items = data["candidates"]
        contents = ""
        for item in items:
            loc = item["location"]
            link = f"{source}{crate}/src/{escape(loc['file'])}#L{loc['line']}"
            facts = [k.replace("_", " ") for k, seen in item["evidence"].items() if seen]
            evidence_text = ", ".join(facts) or "No direct marker recorded"
            contents += (
                f'<article><a href="{link}">{code(item["name"])}</a>'
                f"<small>Matched by {item['matched_by']} · {escape(loc['file'])}:{loc['line']}</small>"
                f"<p>{escape(evidence_text)}</p></article>\n"
            )
        sources += fold(f"{crate}  /  {data['rust_files']} files  ·  {len(items)} matches", contents)

    digests = "".join(
        f"<dt>{escape(label)}</dt><dd>{code(value)}</dd>" for label, value in evidence["sha256"].items()
    )
    template = Template(Path(__file__).with_name("review.template.html").read_text())
    dest.write_text(
        template.substitute(
            version=escape(evidence["version"]),
            pin=evidence["librustzcash"][:10],
            marks=marks,
            stages=stages,
            graph_rows=graph_rows,
            paths=paths,
            sources=sources,
            same=evidence["same"],
            drift=evidence["drift"],
            digests=digests,
            example="".join(f"<li>{code(p)}</li>" for p in evidence["sha3_paths"]),
            **evidence["codec"],
            **evidence["inventory"],
        )
    )
