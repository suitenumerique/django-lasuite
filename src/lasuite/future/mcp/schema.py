"""Conversion of DRF serializers into the JSON Schema of a tool's input."""

from rest_framework import serializers

_SIMPLE_TYPES = [
    (serializers.BooleanField, {"type": "boolean"}),
    (serializers.IntegerField, {"type": "integer"}),
    (serializers.FloatField, {"type": "number"}),
    (serializers.DecimalField, {"type": "number"}),
    (serializers.UUIDField, {"type": "string", "format": "uuid"}),
    (serializers.EmailField, {"type": "string", "format": "email"}),
    (serializers.URLField, {"type": "string", "format": "uri"}),
    (serializers.DateTimeField, {"type": "string", "format": "date-time"}),
    (serializers.DateField, {"type": "string", "format": "date"}),
    (serializers.JSONField, {}),
    (serializers.DictField, {"type": "object"}),
]


def field_schema(field):  # noqa: PLR0912
    """Return the JSON Schema of one serializer field."""
    if isinstance(field, serializers.ChoiceField):
        schema = {"enum": list(field.choices)}
    elif isinstance(field, serializers.ListField):
        schema = {"type": "array", "items": field_schema(field.child)}
        if field.min_length is not None:
            schema["minItems"] = field.min_length
        if field.max_length is not None:
            schema["maxItems"] = field.max_length
    elif isinstance(field, serializers.Serializer):
        schema = serializer_schema(field)
    elif isinstance(field, serializers.CharField):
        schema = {"type": "string"}
        if field.min_length is not None:
            schema["minLength"] = field.min_length
        if field.max_length is not None:
            schema["maxLength"] = field.max_length
    else:
        schema = next((dict(value) for kind, value in _SIMPLE_TYPES if isinstance(field, kind)), {"type": "string"})

    if isinstance(field, serializers.IntegerField | serializers.FloatField | serializers.DecimalField):
        if field.min_value is not None:
            schema["minimum"] = field.min_value
        if field.max_value is not None:
            schema["maximum"] = field.max_value
    if field.help_text:
        schema["description"] = str(field.help_text)
    if field.default is not serializers.empty and not callable(field.default):
        schema["default"] = field.default
    return schema


def serializer_schema(serializer):
    """Return the JSON Schema of an object described by a serializer instance."""
    fields = {name: field for name, field in serializer.fields.items() if not field.read_only}
    schema = {
        "type": "object",
        "properties": {name: field_schema(field) for name, field in fields.items()},
        "additionalProperties": False,
    }
    required = [name for name, field in fields.items() if field.required]
    if required:
        schema["required"] = required
    return schema


def input_schema(serializer_class):
    """Return the inputSchema of a tool; a tool without serializer takes no argument."""
    if serializer_class is None:
        return {"type": "object", "additionalProperties": False}
    return serializer_schema(serializer_class())
