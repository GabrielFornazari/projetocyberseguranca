import logging
import os
from urllib.parse import urlsplit

from client.controller import Client
from client.oidc import OIDC
from client.store import init_db
from common.web import serve, settings


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    issuer, callback, client_id, secret = settings()
    Client.path_db = os.getenv("APP_DB", "var/client.sqlite3")
    init_db(Client.path_db)
    ca_file = os.getenv("OIDC_CA_FILE", "var/localhost.crt") or None
    Client.oidc = OIDC(issuer, callback, client_id, secret, ca_file, os.getenv("OIDC_LOG_TOKEN_PARTS") == "1")
    serve(Client, urlsplit(callback)._replace(path="").geturl())


if __name__ == "__main__":
    main()
