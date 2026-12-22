"""Ограничение частоты запросов с отдельной корзиной для каждого IP."""
import threading
import time

class RateLimiter:
    def __init__(self, rate=0, burst=10):
        if rate < 0 or burst < 1: raise ValueError('Неверные параметры ограничения запросов')
        self.rate, self.burst = rate, burst
        self.clients = {}
        self.lock = threading.Lock()

    def allow(self, ip):
        if self.rate == 0: return True
        with self.lock:
            now = time.monotonic()
            tokens, last = self.clients.get(ip, (self.burst, now))
            tokens = min(self.burst, tokens + (now-last)*self.rate)
            allowed = tokens >= 1
            self.clients[ip] = (tokens - 1 if allowed else tokens, now)
            return allowed
