import json

import datetime

import structlog

from django.core.exceptions import ValidationError
from django.core.serializers.json import DjangoJSONEncoder
from django.db.models import Model
from django.forms import model_to_dict

from mreg.fields import LCICharField, LowerCaseCharField
from mreg.models.base import History

log = structlog.get_logger("mreg.history")


class DjangoJSONModelEncoder(DjangoJSONEncoder):
    def default(self, o):
        if isinstance(o, Model):
            return model_to_dict(o)
        elif isinstance(o, datetime.date):
            return super().default(o)

        log.warning("DjangoJSONModelEncoder, unexpected type: '%s'", type(o))
        return super().default(o)


def record_host_membership(user, host, relation, action, **changes):
    """A direct membership edit and its audit record commit together."""
    History.objects.create(
        user=user.username, resource="host", name=host.name, model_id=host.pk,
        model=relation, action=action, data=changes,
    )


class HistoryLog:
    def save_log(self, action, serializer, data, orig_data=None):
        if serializer.Meta.model == self.model:
            model_id = serializer.data["id"]
            name = serializer.data["name"]
        else:
            obj = data.get(
                self.foreign_key_name, serializer.data.get(self.foreign_key_name, None)
            )
            if isinstance(obj, self.model):
                pass
            elif isinstance(obj, int):
                obj = self.model.objects.get(id=obj)
            elif obj is None:
                return
            model_id = obj.id
            name = obj.name
        data = self.normalize_lowercase_fields(serializer, data)
        self.manipulate_data(action, serializer, data, orig_data)
        if action == "update":
            data = {"current_data": orig_data, "update": data}
        model = serializer.Meta.model.__name__
        json_data = self.get_jsondata(data)
        history = History(
            user=self.request.user,
            resource=self.log_resource,
            name=name,
            model_id=model_id,
            model=model,
            action=action,
            data=json_data,
            data_v1=json.dumps(json_data),
        )

        try:
            history.full_clean()
        except ValidationError:
            log.exception("ValidationError occured during full_clean()", exc_info=True)
            return
        history.save()

    @staticmethod
    def normalize_lowercase_fields(serializer, data):
        """Use the saved instance's values for lowercase fields, since validated_data holds the raw input."""
        instance = serializer.instance
        if not isinstance(instance, Model):
            return data
        data = dict(data)
        for field in instance._meta.concrete_fields:
            if isinstance(field, (LowerCaseCharField, LCICharField)) and field.name in data:
                data[field.name] = getattr(instance, field.attname)
        return data

    @staticmethod
    # Must implement in own inherited class
    def manipulate_data(action, serializer, data, orig_data):
        pass

    @staticmethod
    def get_jsondata(data):
        return json.loads(json.dumps(data, cls=DjangoJSONModelEncoder))

    def save_log_create(self, serializer):
        self.save_log("create", serializer, serializer.validated_data)

    def save_log_update(self, serializer):
        self.save_log(
            "update", serializer, serializer.validated_data, orig_data=self.orig_data
        )

    def save_log_m2m_alteration(self, method, instance):
        data = {
            "relation": self.m2m_field,
            "id": str(instance.id),
            "name": instance.name,
        }
        model = instance.__class__.__name__
        action = method.__name__
        history = History(
            user=self.request.user,
            resource=self.log_resource,
            name=self.object.name,
            model_id=self.object.id,
            model=model,
            action=action,
            data=data,
        )

        try:
            history.full_clean()
        except ValidationError:
            log.exception("ValidationError occured during full_clean()", exc_info=True)
            return
        history.save()

    def perform_create(self, serializer, **kwargs):
        super().perform_create(serializer)
        self.save_log_create(serializer)

    def perform_update(self, serializer):
        # Make sure to get the original data before serializer.save()
        self.orig_data = self.get_serializer(serializer.instance).data
        super().perform_update(serializer)
        self.save_log_update(serializer)

    def perform_destroy(self, instance):
        serializer = self.get_serializer(instance)
        # Keep copy before it is destroyed
        data = serializer.data.copy()
        super().perform_destroy(instance)
        self.save_log("destroy", serializer, data)

    def perform_m2m_alteration(self, method, instance):
        super().perform_m2m_alteration(method, instance)
        self.save_log_m2m_alteration(method, instance)
