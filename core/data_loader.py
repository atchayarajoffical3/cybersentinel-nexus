
"""Load security events from CSV files."""

import pandas as pd

from core.data_validator import validate_events


def load_csv(file):

    try:
        data = pd.read_csv(file)
    except Exception as error:
        raise ValueError(
            f"Unable to read CSV: {error}"
        ) from error

    return validate_events(data)


def load_dataframe(data):

    return validate_events(data)
