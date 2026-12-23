"""Pin every outbound HTTP connection to a validated public DNS answer."""

import ipaddress
import socket

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError
from urllib3.util import connection as socket_connection


def public_address(host: str) -> str | None:
    """Return a public IP to connect to, rejecting mixed public/private DNS."""
    addresses = {ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(
        host, None, type=socket.SOCK_STREAM
    )}
    if not addresses or any(not address.is_global for address in addresses):
        return None
    return str(sorted(addresses, key=lambda address: (address.version, int(address)))[0])


class _PublicConnection:
    def _new_conn(self):
        try:
            address = public_address(self.host)
            if address is None:
                raise OSError("адрес не является публичным")
            # Connect directly to the checked numeric IP. Never assign
            # _dns_host: in urllib3 it aliases host and would break TLS SNI.
            return socket_connection.create_connection(
                (address, self.port), self.timeout,
                source_address=self.source_address,
                socket_options=self.socket_options,
            )
        except OSError as exc:
            raise NewConnectionError(self, f"не удалось открыть публичное соединение: {exc}") from exc


class PublicHTTPConnection(_PublicConnection, HTTPConnection):
    pass


class PublicHTTPSConnection(_PublicConnection, HTTPSConnection):
    pass


class PublicHTTPPool(HTTPConnectionPool):
    ConnectionCls = PublicHTTPConnection


class PublicHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = PublicHTTPSConnection


class PublicHTTPAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": PublicHTTPPool,
            "https": PublicHTTPSPool,
        }

    def send(self, request, **kwargs):
        if kwargs.get("proxies"):
            raise requests.RequestException("прокси для скачивания не поддерживается")
        return super().send(request, **kwargs)
