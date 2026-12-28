"""How the longer emails are laid out: lined-up rows, and numbered steps."""
import textwrap

WIDTH = 64


def line(label, value, note=""):
    return f"  {label:<18} {value:<9} {note}".rstrip()


def row(label, text):
    """Like line(), for text that may need more than one line."""
    first, *rest = textwrap.wrap(text, WIDTH - 21) or [""]
    return "\n".join([line(label, first), *(" " * 21 + part for part in rest)])


def paragraph(text):
    return textwrap.wrap(text, WIDTH)


def steps(texts):
    """WHAT TO DO, numbered. A line break in a step is kept, for a command."""
    lines = ["WHAT TO DO"]
    for number, text in enumerate(texts, 1):
        first, *rest = [part for paragraph in text.split("\n")
                        for part in textwrap.wrap(paragraph, WIDTH - 4)]
        lines += [f"  {number}. {first}", *(f"     {part}" for part in rest)]
    return lines


def join(*sections):
    return "\n\n".join("\n".join(section) for section in sections)
