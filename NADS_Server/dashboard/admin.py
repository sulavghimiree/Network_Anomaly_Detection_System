from django.contrib import admin
from .models import AttackLog, BlockedIP

# Register your models here.

admin.site.register(AttackLog)
admin.site.register(BlockedIP)
