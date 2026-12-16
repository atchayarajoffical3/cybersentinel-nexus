
"""Build an investigation graph from correlated events."""

import networkx as nx

from core.correlation_engine import correlate_events


def build_attack_graph(data, window_minutes=None):

    df = data.copy().reset_index(drop=True)

    relationships = correlate_events(
        df,
        window_minutes=window_minutes
    )

    graph = nx.Graph()

    for index, row in df.iterrows():

        graph.add_node(
            index,
            event_id=f"EVT-{index + 1:04d}",
            timestamp=str(row["timestamp"]),
            source_ip=row["source_ip"],
            username=row["username"],
            event_type=row["event_type"],
            asset=row["asset"]
        )

    for _, relationship in relationships.iterrows():

        first = int(relationship["event_a"])
        second = int(relationship["event_b"])

        graph.add_edge(
            first,
            second,
            shared_attributes=relationship["shared_attributes"],
            time_gap_minutes=relationship["time_gap_minutes"],
            strength=relationship["relationship_strength"]
        )

    return graph


def get_connected_investigations(graph):

    investigations = []

    for component in nx.connected_components(graph):

        nodes = sorted(component)

        investigations.append({
            "event_count": len(nodes),
            "event_indexes": nodes,
            "event_ids": [
                graph.nodes[node]["event_id"]
                for node in nodes
            ]
        })

    return sorted(
        investigations,
        key=lambda item: item["event_count"],
        reverse=True
    )


def get_graph_summary(graph):

    return {
        "total_events": graph.number_of_nodes(),
        "relationships": graph.number_of_edges(),
        "investigation_groups": nx.number_connected_components(graph),
        "isolated_events": list(nx.isolates(graph))
    }
