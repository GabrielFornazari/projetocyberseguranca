from pathlib import Path
from string import Template
from textwrap import indent

from common.security import html_escape

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def load_template(name):
    service, page = name.split("/", 1)
    path = PROJECT_ROOT / service / "templates" / f"{page}.html"
    return Template(path.read_text(encoding="utf-8"))


def render_page(template, title, brand, theme, context):
    # Os valores do controlador entram como texto. Só o HTML do template entra no layout.
    content = load_template(template).substitute(
        {name: html_escape(value) for name, value in context.items()}
    )
    return load_template("common/layout").substitute(
        title=html_escape(title),
        brand=html_escape(brand),
        theme=html_escape(theme),
        content=indent(content.rstrip(), " " * 20),
    )
