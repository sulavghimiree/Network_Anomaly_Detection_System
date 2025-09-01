from django.urls import path
from . import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('api/data/', views.get_attack_data, name='attack_data'),
    path('api/logs/', views.get_attack_logs, name='attack_logs'),
    path('predict/', views.predict_view, name='predict_view'),
    path('api/daily-stats/', views.get_daily_stats, name='daily_stats'),
    path('api/block-ip/', views.block_ip_view, name='block_ip_view'),
    path('api/blocked-ips/', views.get_blocked_ips, name='get_blocked_ips'),
    path('api/unblock-ip/', views.unblock_ip_view, name='unblock_ip_view'),
    path('get_attack_logs_filtered/', views.get_attack_logs_filtered, name='get_attack_logs_filtered'),
    path('filtered_logs/', views.filtered_logs_view, name='filtered_logs'),
]