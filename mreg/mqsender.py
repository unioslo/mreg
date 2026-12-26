import json
import logging
import os
from threading import local
import ssl
import time
from datetime import datetime, timezone

import pika
from django.conf import settings
from django.db import transaction
from pika.exceptions import (AMQPConnectionError, ConnectionClosedByBroker,
                             StreamLostError)


logger = logging.getLogger(__name__)
_worker = local()


class MQSender:

    def __new__(cls):
        if not hasattr(_worker, "sender"):
            _worker.sender = super().__new__(cls)
        return _worker.sender

    def __init__(self):
        config = getattr(settings, "MQ_CONFIG", None)
        identity = (os.getpid(), config)
        if getattr(self, "_identity", None) == identity:
            return
        self.mq_channel = None
        self.mq_id = time.time_ns() // 1_000_000

        # We accept an empty configuration, this disables the MQ
        if config is None:
            self._identity = identity
            return
        
        # However, if we have a configuration, it must be a dictionary,
        # and it must contain the keys host, username, password, and exchange
        if not isinstance(config, dict):
            raise ValueError('MQ_CONFIG must be a dictionary')
        
        for key in ['host', 'username', 'password', 'exchange']:
            if key not in config:
                raise ValueError(f'MQ_CONFIG must contain the key {key}')
        self._identity = (os.getpid(), config.copy())


    @classmethod
    def after_commit(cls, obj, routing_key):
        # Snapshot the event before the model instance can change or be deleted.
        event = obj.copy()
        transaction.on_commit(lambda: cls().send_event(event, routing_key), robust=True)

    def send_event(self, obj, routing_key):
        config = getattr(settings, 'MQ_CONFIG', None)
        if config is None:
            return

        # Add an id property to the event
        obj['id'] = self.mq_id
        self.mq_id += 1

        # Add a timestamp to the event
        local_time = datetime.now(timezone.utc).astimezone()
        obj['timestamp'] = local_time.isoformat()

        for _ in range(4):
            if self.mq_channel is None or self.mq_channel.connection.is_closed:
                credentials = pika.credentials.PlainCredentials(
                    username=config['username'],
                    password=config['password'],
                )
                ssl_options = None
                if config.get('ssl', False):
                    ssl_context = ssl.create_default_context()
                    ssl_options = pika.SSLOptions(ssl_context, config['host'])
                connection_parameters = pika.ConnectionParameters(
                    host=config['host'],
                    socket_timeout=2, stack_timeout=4, blocked_connection_timeout=4,
                    credentials=credentials,
                    ssl_options = ssl_options,
                    virtual_host = config.get('virtual_host','/'),
                )
                try:
                    connection = pika.BlockingConnection(connection_parameters)
                    self.mq_channel = connection.channel()
                    if config.get('declare',False):
                        self.mq_channel.exchange_declare(
                            exchange=config['exchange'],
                            exchange_type='topic'
                        )
                except AMQPConnectionError:
                    self.mq_channel = None
                    continue

            try:
                self.mq_channel.basic_publish(
                    exchange=config['exchange'],
                    routing_key=routing_key,
                    body=json.dumps(obj),
                    properties=pika.BasicProperties(content_type="application/json"),
                )
                return
            except (ConnectionClosedByBroker, StreamLostError):
                self.mq_channel = None
        logger.error("Message delivery failed after retries for %s, event %s", routing_key, obj["id"])
