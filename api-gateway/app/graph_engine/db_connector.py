"""Experimental Neo4j connector for the graph prototype.

The ``neo4j`` driver is imported lazily so the rest of the gateway (and
the test suite) works without it installed. Node labels cannot be bound
as Cypher parameters, so the label is validated against a strict
identifier pattern before it is interpolated into the query — anything
else is rejected rather than executed.
"""

import re

_LABEL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class GraphConnector:
    def __init__(self, uri, user, password):
        from neo4j import GraphDatabase

        self.driver = GraphDatabase.driver(uri, auth=(user, password))

    def close(self):
        self.driver.close()

    def create_node(self, node_type, properties):
        if not _LABEL.match(node_type):
            raise ValueError(f"Invalid node label: {node_type!r}")
        with self.driver.session() as session:
            session.execute_write(self._create_and_return, node_type, properties)

    @staticmethod
    def _create_and_return(tx, node_type, props):
        query = f"CREATE (n:{node_type} $props) RETURN n"
        tx.run(query, props=props)
