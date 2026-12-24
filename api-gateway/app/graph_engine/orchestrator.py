"""Experimental orchestrator: parse code, optionally store it in Neo4j.

Without Neo4j credentials in the environment (``NEO4J_URI``,
``NEO4J_USER``, ``NEO4J_PASSWORD``) it runs parse-only and returns the
graph structure, which is how the tests exercise it. No credentials are
hardcoded. This prototype is not part of the maintained scanner path.
"""

import os

try:  # package import (uvicorn app.main) vs direct script execution
    from .parser import CodeParser
    from .db_connector import GraphConnector
except ImportError:  # pragma: no cover
    from parser import CodeParser
    from db_connector import GraphConnector


class OracleEngine:
    def __init__(self, db=None):
        self.parser = CodeParser()
        self.db = db if db is not None else self._connect_from_env()

    @staticmethod
    def _connect_from_env():
        uri = os.environ.get("NEO4J_URI")
        user = os.environ.get("NEO4J_USER")
        password = os.environ.get("NEO4J_PASSWORD")
        if not (uri and user and password):
            return None
        return GraphConnector(uri, user, password)

    def ingest_code(self, source_code) -> dict:
        graph = self.parser.parse_code(source_code)
        if self.db is not None:
            for node in graph["nodes"]:
                self.db.create_node(
                    node["type"], {"name": node["name"], "line": node["line"]}
                )
        return graph


if __name__ == "__main__":
    engine = OracleEngine()
    print(engine.ingest_code("def main():\n    return helper()\n"))
