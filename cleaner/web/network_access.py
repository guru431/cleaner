"""Подмножество клиентских сетей хоста, разрешённое администратором Cleaner."""
from cleaner.native import rust

SETTING = rust.NETWORKS_KEY
NetworkAccess = rust.NetworkAccess
