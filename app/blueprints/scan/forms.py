from flask_wtf import FlaskForm
from flask_wtf.file import FileField
from wtforms import HiddenField, SelectField, StringField, SubmitField, TextAreaField


class ScanForm(FlaskForm):
    """Layout only. Validation arrives with the scanner, which is what uses it."""

    input_type = HiddenField(default="paste")
    content = TextAreaField("AI answer, code or list of packages")
    file = FileField("requirements.txt or package.json")
    name = StringField("Package name")
    version = StringField("Version (optional)")
    ecosystem = SelectField("Registry", choices=[("pypi", "PyPI"), ("npm", "npm")])
    submit = SubmitField("Check packages")
