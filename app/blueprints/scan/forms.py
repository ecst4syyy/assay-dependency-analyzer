from flask_wtf import FlaskForm
from flask_wtf.file import FileField
from wtforms import HiddenField, SelectField, StringField, SubmitField, TextAreaField

from app.services.parser import ParseError, parse_single, parse_text, parse_upload

NOTHING_FOUND = "No package names found. Paste an install command, code, or one name per line."


class ScanForm(FlaskForm):
    input_type = HiddenField(default="paste")
    content = TextAreaField("AI answer, code or list of packages")
    file = FileField("requirements.txt or package.json")
    name = StringField("Package name")
    version = StringField("Version (optional)")
    ecosystem = SelectField("Registry", choices=[("pypi", "PyPI"), ("npm", "npm")])
    submit = SubmitField("Check packages")

    def read(self):
        """Parse whichever input was used.

        Returns (input type, raw bytes, ParseResult, label), or None after
        putting an error on the field concerned.
        """
        kind = self._kind()
        field = {"paste": self.content, "upload": self.file, "single": self.name}[kind]
        try:
            raw, parsed, label = getattr(self, f"_read_{kind}")()
        except ParseError as exc:
            field.errors = [*field.errors, str(exc)]
            return None
        if not parsed.packages:
            field.errors = [*field.errors, NOTHING_FOUND]
            return None
        return kind, raw, parsed, label

    def _kind(self):
        filled = {
            "paste": bool((self.content.data or "").strip()),
            "upload": bool(self.file.data),
            "single": bool((self.name.data or "").strip()),
        }
        chosen = self.input_type.data if self.input_type.data in filled else "paste"
        if not filled[chosen]:
            # Without JavaScript there are no tabs, so go by what was filled in.
            chosen = next((kind for kind, used in filled.items() if used), chosen)
        self.input_type.data = chosen
        return chosen

    def _read_paste(self):
        text = self.content.data or ""
        return text.encode(), parse_text(text, self.ecosystem.data), None

    def _read_upload(self):
        if not self.file.data:
            raise ParseError("Choose a file first.")
        data = self.file.data.read()
        filename = self.file.data.filename
        return data, parse_upload(filename, data), filename

    def _read_single(self):
        name, version = self.name.data or "", self.version.data or ""
        parsed = parse_single(self.ecosystem.data, name, version)
        return f"{name}\n{version}".encode(), parsed, parsed.packages[0].name
