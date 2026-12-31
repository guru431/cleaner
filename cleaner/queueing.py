"""Общий бюджет работы службы: резерв до чтения файла и до записи задания в БД."""
from cleaner.native import rust


class QueueFull(Exception):
    def __init__(self, personal: bool = False):
        self.status = 429 if personal else 503
        self.retry_after = 5
        super().__init__("Личная очередь заполнена: повторите позже" if personal else "Служба занята: повторите позже")


Budget = rust.Budget
Reservation = rust.Reservation
