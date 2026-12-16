
"""Counterfactual risk sensitivity analysis."""

import pandas as pd

from core.risk_engine import calculate_risk


def analyze_counterfactuals(data):

    original = calculate_risk(data)

    results = []

    for index in data.index:

        modified = data.drop(index).copy()

        new_result = calculate_risk(modified)

        results.append({
            "removed_event": index,
            "original_score": original["score"],
            "new_score": new_result["score"],
            "score_difference": (
                original["score"] - new_result["score"]
            )
        })

    return {
        "original": original,
        "comparisons": pd.DataFrame(results)
    }
