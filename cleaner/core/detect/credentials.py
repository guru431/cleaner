"""Слой 2: учётные записи и пары «логин / пароль» по контексту.

Учётная запись — значение ключа входа (логин, login, user, username, User Id), слово после «логин», имя в журнале
Windows («Account Name:» рядом с «Account Domain:») и в строке sshd («Failed password for … from», «Invalid user … from»).
Пара — «логин / пароль» и «логин:пароль» после слов «доступ», «учётка», «креды»; пароль скрывается, только если похож на
пароль. Имя входа — латиницей; адрес e-mail, «ДОМЕН\\логин» и путь профиля находят слои 1 и 3."""
from cleaner.native import rust

name = "secrets"
detect = rust.detect_credentials
