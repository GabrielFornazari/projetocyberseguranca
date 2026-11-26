import argparse
import getpass
import os

import bcrypt

from common.security import random_token
from common.web import database, serve, settings
from provider.controller import Provider
from provider.store import Store


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command")
    admin = commands.add_parser("criar-admin")
    for argument in ("usuario", "nome", "email"):
        admin.add_argument(argument)
    commands.add_parser("girar-chave")
    args = parser.parse_args()
    issuer, callback, client_id, secret = settings()
    store = Store(os.getenv("AUTH_DB", "var/provider.sqlite3"), client_id, secret, callback)
    if args.command == "criar-admin":
        password = getpass.getpass("Senha do administrador: ")
        if password != getpass.getpass("Repita a senha: "):
            parser.error("As senhas precisam ser iguais.")
        try:
            store.create_user(args.usuario, password, args.nome, args.email, "admin")
        except ValueError as error:
            parser.error(str(error))
        print("Administrador cadastrado.")
    elif args.command == "girar-chave":
        with database(store.path, write=True) as conn:
            print("Chave ativa:", store.rotate_key(conn))
    else:
        Provider.store, Provider.issuer, Provider.callback = store, issuer, callback
        Provider.dummy_hash = bcrypt.hashpw(random_token().encode(), bcrypt.gensalt(12))
        serve(Provider, issuer)


if __name__ == "__main__":
    main()
