"""Transformations de présentation sans effet sur les données d'audit."""


def compact_display(value):
    """Retirer uniquement les valeurs null; préserver False, 0 et les listes vides."""
    if isinstance(value, dict):
        return {key: compact_display(item) for key, item in value.items()
                if item is not None}
    if isinstance(value, list):
        return [compact_display(item) for item in value if item is not None]
    return value


_ABSENT = object()


def readable_projection(value):
    """Projection *affichage seulement*: retire null, {}, [], chaînes vides.

    Conserve sans exception False, 0, les valeurs et les tableaux non vides.
    Ne doit jamais être transmise au moteur d'audit ou à la normalisation.
    """
    if value is None:
        return _ABSENT
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            cleaned = readable_projection(item)
            if cleaned is not _ABSENT:
                out[key] = cleaned
        return out if out else _ABSENT
    if isinstance(value, list):
        out = []
        for item in value:
            cleaned = readable_projection(item)
            if cleaned is not _ABSENT:
                out.append(cleaned)
        return out if out else _ABSENT
    if isinstance(value, str) and not value.strip():
        return _ABSENT
    return value


def readable_json(value):
    """Résultat JSON-sérialisable, y compris si l'objet racine est vide."""
    result = readable_projection(value)
    return {} if result is _ABSENT else result
