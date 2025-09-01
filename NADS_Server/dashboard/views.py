import subprocess
import logging
import ipaddress
from django.shortcuts import render
from django.views.decorators.csrf import csrf_exempt
from ml_model.predict import predict_intrusion
from django.views.decorators.http import require_http_methods
import json
from django.utils import timezone
from .models import AttackLog, BlockedIP
from django.http import JsonResponse, HttpResponse, HttpResponseNotAllowed
from datetime import timedelta, datetime

def dashboard(request):
    return render(request, 'dashboard.html')

def get_attack_data(request):
    """Get 5-minute attack data for the live graph"""
    now = timezone.now()
    five_minutes_ago = now - timedelta(minutes=5)
    logs = AttackLog.objects.filter(timestamp__gte=five_minutes_ago)
    
    attack_data = {
        'labels': [],
        'DDOS': [],
        'PortScan': [],
        'SqlInjection': [],
        'BruteForce': [],
        'Normal': [],
    }
    
    interval = timedelta(seconds=20)  # 20-second intervals
    current = five_minutes_ago
    while current < now:
        next_interval = current + interval
        attack_data['labels'].append(current.strftime("%H:%M:%S"))
        for attack_type in ['DDOS', 'PortScan', 'SqlInjection', 'BruteForce', 'Normal']:
            count = logs.filter(attack=attack_type, timestamp__gte=current, timestamp__lt=next_interval).count()
            attack_data[attack_type].append(count)
        current = next_interval
    
    return JsonResponse(attack_data)

def get_daily_stats(request):
    """Get daily attack statistics for the status cards"""
    now = timezone.now()
    one_day_ago = now - timedelta(days=1)
    logs = AttackLog.objects.filter(timestamp__gte=one_day_ago)
    
    daily_counts = {}
    for attack_type in ['DDOS', 'PortScan', 'SqlInjection', 'BruteForce', 'Normal']:
        daily_counts[attack_type] = logs.filter(attack=attack_type).count()
    
    return JsonResponse({'daily_counts': daily_counts})

def get_attack_logs(request):
    """Get attack logs for the incident log section"""
    now = timezone.now()
    one_day_ago = now - timedelta(days=1)  # Keep logs for 24 hours
    logs = AttackLog.objects.filter(timestamp__gte=one_day_ago).exclude(attack='Normal').order_by('-timestamp')
    total_attacks = logs.count()
    logs_data = [
        {
            'timestamp': log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            'host_ip': log.host_ip,
            'destination_ip': log.destination_ip,
            'attack': log.attack
        } for log in logs
    ]
    return JsonResponse({'logs': logs_data, 'total_attacks': total_attacks})

@csrf_exempt
def predict_view(request):
    if request.method == "POST":
        try:
            data = json.loads(request.body)
            predict_intrusion(data)
        except ValueError as e:
            print("ValueError:", e)
        return HttpResponse(status=204)
    return HttpResponse(status=405)

logger = logging.getLogger(__name__)


@csrf_exempt
@require_http_methods(["POST"])
def block_ip_view(request):
    """
    Handles the blocking of an IP address via Windows Firewall using netsh.
    Expects JSON: {'ip': 'x.x.x.x', 'duration': '1', 'reason': '...'}
    """
    try:
        data = json.loads(request.body)
        ip_address = data.get('ip')
        duration_str = data.get('duration', '1') # Default to 1 hour if not provided or invalid
        reason = data.get('reason', 'Blocked via dashboard')

        # --- Validate Input ---
        if not ip_address:
            return JsonResponse({'error': 'IP address is required.'}, status=400)

        try:
            ip_obj = ipaddress.ip_address(ip_address)
            # Optional: Prevent blocking private IPs
            # if ip_obj.is_private:
            #     return JsonResponse({'error': 'Blocking private IP addresses is not allowed.'}, status=400)
        except ValueError:
            return JsonResponse({'error': 'Invalid IP address format.'}, status=400)

        # --- Check if already blocked ---
        if BlockedIP.objects.filter(ip_address=ip_address).exists():
            # You can choose to return an error or just update the existing record
            # For now, let's prevent duplicate blocking attempts
            existing_block = BlockedIP.objects.get(ip_address=ip_address)
            return JsonResponse({
                'message': f'IP address {ip_address} is already blocked.',
                'blocked_ip': {
                    'id': existing_block.id,
                    'ip_address': existing_block.ip_address,
                    'blocked_at': existing_block.blocked_at.isoformat(),
                    'reason': existing_block.reason,
                    'duration': existing_block.duration
                }
            }, status=200) # Or 409 Conflict if preferred

        # --- Prepare netsh command ---
        # Map duration string to integer for the model
        try:
            if duration_str == 'permanent':
                duration_value = 0 # As defined in the model choices
            else:
                duration_value = int(duration_str)
                # Optional: Validate against choices if strictly required
                # if duration_value not in [1, 24, 168, 720]:
                #     raise ValueError("Invalid duration value")
        except (ValueError, TypeError):
            duration_value = 1 # Default to 1 hour on error

        safe_reason = reason.replace(" ", "_")[:50] # Basic sanitization for rule name
        # Include timestamp for uniqueness if same IP blocked multiple times
        timestamp_part = int(timezone.now().timestamp())
        rule_name = f"CDP_Blocked_IP_{ip_address}_{safe_reason}_{timestamp_part}"

        

        cmd = [
            'powershell',
            '-Command',
            f'New-NetFirewallRule -DisplayName "{rule_name}" -Direction Inbound -RemoteAddress {ip_address} -Action Block -Profile Any'
        ]


        # --- Execute the command ---
        # Important: The Django process needs permission to run netsh and modify firewall rules.
        # This usually means running Django (e.g., with `python manage.py runserver`)
        # from an elevated command prompt (Run as Administrator).
        logger.info(f"Attempting to block IP {ip_address} with command: {' '.join(cmd)}")
        result_in = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True, # Raise CalledProcessError if command fails (non-zero exit code)
            timeout=30 # Timeout after 30 seconds
        )
        logger.info(f"Successfully blocked incoming IP {ip_address}. netsh output: {result_in.stdout}")

        # --- Optional: Block outgoing traffic ---
        # cmd[7] = 'dir=out' # Change direction (index 7 is 'dir=in')
        # result_out = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=30)
        # logger.info(f"Successfully blocked outgoing IP {ip_address}. netsh output: {result_out.stdout}")

        # --- Save to Database ---
        blocked_entry = BlockedIP.objects.create(
            ip_address=ip_address,
            duration=duration_value, # Store the integer duration
            reason=reason,
            # rule_name=rule_name, # If you added this field to the model
        )
        logger.info(f"Blocked IP {ip_address} recorded in database.")

        # Return success response
        return JsonResponse({
            'message': f'IP address {ip_address} blocked successfully using Windows Firewall rule: {rule_name}',
            'blocked_ip': {
                'id': blocked_entry.id,
                'ip_address': blocked_entry.ip_address,
                'blocked_at': blocked_entry.blocked_at.isoformat(),
                'reason': blocked_entry.reason,
                'duration': blocked_entry.duration
            }
        })

    except json.JSONDecodeError:
        logger.error("Invalid JSON received in block_ip_view")
        return JsonResponse({'error': 'Invalid JSON data.'}, status=400)
    except subprocess.CalledProcessError as e:
        error_msg = f"Failed to block IP {ip_address} using netsh. Stderr: {e.stderr}"
        logger.error(error_msg)
        return JsonResponse({'error': f'Failed to block IP address. System error.'}, status=500)
    except subprocess.TimeoutExpired:
        error_msg = f"Timeout expired while trying to block IP {ip_address} using netsh."
        logger.error(error_msg)
        return JsonResponse({'error': 'Timeout occurred while blocking IP address.'}, status=500)
    except Exception as e: # Catch other unexpected errors
        error_msg = f"An unexpected error occurred while blocking IP {ip_address}: {str(e)}"
        logger.error(error_msg, exc_info=True) # Log the full traceback
        return JsonResponse({'error': 'An internal server error occurred.'}, status=500)


def get_blocked_ips(request):
    """
    API endpoint to fetch the list of currently blocked IPs from the database.
    """
    if request.method != 'GET':
        return HttpResponseNotAllowed(['GET'])

    try:
        # Fetch blocked IPs, ordered by most recent
        blocked_ips = BlockedIP.objects.all().order_by('-blocked_at')

        blocked_data = []
        for ip_obj in blocked_ips:
            duration_label = "Permanent" if ip_obj.is_permanent() else f"{ip_obj.duration} Hour(s)"
            blocked_data.append({
                'id': ip_obj.id,
                'ip_address': ip_obj.ip_address,
                'reason': ip_obj.reason,
                'blocked_at': ip_obj.blocked_at.strftime("%Y-%m-%d %H:%M:%S"),
                'duration_label': duration_label,
                # 'rule_name': ip_obj.rule_name, # If you added this field
            })

        return JsonResponse({'blocked_ips': blocked_data})

    except Exception as e:
        logger.error(f"Error fetching blocked IPs: {e}", exc_info=True)
        return JsonResponse({'error': 'Failed to fetch blocked IPs.'}, status=500)

# --- Optional: Add Unblock View ---
# If you want to add unblocking functionality via the dashboard later,
# you can add a view similar to the one in the previous example.
# For now, the model and block view are the core requirements.
# --- End Optional ---

# views.py (append this function)

@csrf_exempt
@require_http_methods(["POST"])
def unblock_ip_view(request):
    """
    Handles the unblocking of an IP address by deleting the corresponding
    Windows Firewall rule(s) using netsh.
    Expects JSON: {'ip': 'x.x.x.x'}
    """
    try:
        data = json.loads(request.body)
        ip_address = data.get('ip')

        # --- Validate Input ---
        if not ip_address:
            return JsonResponse({'error': 'IP address is required.'}, status=400)
        try:
            ip_obj = ipaddress.ip_address(ip_address)
        except ValueError:
            return JsonResponse({'error': 'Invalid IP address format.'}, status=400)

        # --- Check if IP is blocked in the database ---
        # Although the frontend might prevent this, it's good to check.
        # We need the database record to potentially find the rule name(s).
        # blocked_entries = BlockedIP.objects.filter(ip_address=ip_address)
        # if not blocked_entries.exists():
        #     return JsonResponse({'error': f'IP address {ip_address} is not recorded as blocked.'}, status=400)

        # --- Strategy for Unblocking ---
        # Finding the exact rule name created by `block_ip_view` can be tricky if
        # the rule name format changes or if multiple rules exist for the same IP.
        # A robust approach is to find and delete all inbound firewall rules
        # that block the specific IP address.
        # netsh advfirewall firewall show rule name=all dir=in | findstr /i "block.*remoteip.*{ip_address}"

        # However, parsing the output of `netsh show rule` reliably can be complex.
        # A simpler, but potentially broader, approach is to delete rules based on
        # a common naming pattern used when blocking.
        # The `block_ip_view` uses a name like: f"CDP_Blocked_IP_{ip_address}_{safe_reason}_{timestamp_part}"

        # Let's use `netsh advfirewall firewall delete rule` with `name=CDP_Blocked_IP_{ip_address}*`
        # This will delete all rules starting with that prefix for the IP.
        # Note: The '*' wildcard works with the `name` parameter in `delete rule`.

        # --- Prepare netsh delete command ---
        # Target rules by name prefix associated with our application and the IP
        rule_name_prefix = f"CDP_Blocked_IP_{ip_address}"

        cmd_delete = [
            'powershell',
            '-Command',
            f'''
            $ip = "{ip_address}";
            Get-NetFirewallRule | Where-Object {{
            $_.Action -eq "Block" -and ((Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $_).RemoteAddress -contains $ip)
        }} | Remove-NetFirewallRule
        '''
        ]
        # --- Execute the delete command ---
        # Important: The Django process needs permission to run netsh and modify firewall rules.
        # This usually means running Django (e.g., with `python manage.py runserver`)
        # from an elevated command prompt (Run as Administrator).
        logger.info(f"Attempting to unblock IP {ip_address} with command: {' '.join(cmd_delete)}")
        
        # Use `check=False` because `netsh delete rule` returns 1 (error) if no rules are found to delete,
        # which is not necessarily an error for our application logic (IP might not be blocked or rule deleted manually).
        # We will check the output or assume success if no exception is raised during execution.
        result_delete = subprocess.run(
            cmd_delete,
            capture_output=True,
            text=True,
            # check=True, # Do not use check=True here
            timeout=30 # Timeout after 30 seconds
        )

        # Check the result. netsh delete rule returns 0 on success (rules deleted) or 1 if no matching rules found.
        if result_delete.returncode == 0:
             success_msg = f"Successfully unblocked IP {ip_address}. Rules deleted."
             logger.info(success_msg + f" netsh output: {result_delete.stdout}")
        elif result_delete.returncode == 1 and "No rules match" in result_delete.stdout:
             # This is an expected outcome if the IP wasn't actually blocked via a matching rule name
             success_msg = f"No matching firewall rules found for IP {ip_address} using name prefix '{rule_name_prefix}*'. IP considered unblocked or rule removed externally."
             logger.info(success_msg)
        else:
            # An actual error occurred during execution (e.g., timeout, permission denied, netsh crash)
            error_msg = f"Failed to unblock IP {ip_address} using netsh delete rule. Return code: {result_delete.returncode}. Stderr: {result_delete.stderr}"
            logger.error(error_msg)
            return JsonResponse({'error': f'Failed to unblock IP address. System error during rule deletion.'}, status=500)


        # --- Remove from Database ---
        # Regardless of whether the firewall rule existed, remove the database record(s).
        # It's possible the rule was deleted manually but the DB record remained.
        deleted_count, _ = BlockedIP.objects.filter(ip_address=ip_address).delete()
        if deleted_count > 0:
            logger.info(f"Deleted {deleted_count} database record(s) for IP {ip_address}.")
        else:
            logger.info(f"No database records found for IP {ip_address} to delete.")

        # Return success response
        return JsonResponse({
            'message': f'IP address {ip_address} unblocked successfully. Associated firewall rules (if any) deleted and database record(s) removed.',
            'unblocked_ip': ip_address
        })

    except json.JSONDecodeError:
        logger.error("Invalid JSON received in unblock_ip_view")
        return JsonResponse({'error': 'Invalid JSON data.'}, status=400)
    except subprocess.TimeoutExpired:
        error_msg = f"Timeout expired while trying to unblock IP {ip_address} using netsh."
        logger.error(error_msg)
        return JsonResponse({'error': 'Timeout occurred while unblocking IP address.'}, status=500)
    except Exception as e: # Catch other unexpected errors
        error_msg = f"An unexpected error occurred while unblocking IP {ip_address}: {str(e)}"
        logger.error(error_msg, exc_info=True) # Log the full traceback
        return JsonResponse({'error': 'An internal server error occurred.'}, status=500)

from django.utils import timezone
from datetime import datetime  # Add this import

def get_attack_logs_filtered(request):
    """
    Get attack logs filtered by year, month, day, and optionally hour.
    """
    try:
        year_str = request.GET.get('year')
        month_str = request.GET.get('month')
        day_str = request.GET.get('day')
        hour_str = request.GET.get('hour')  # Optional

        if not all([year_str, month_str, day_str]):
            return JsonResponse({'error': 'Year, month, and day are required parameters.'}, status=400)

        try:
            year = int(year_str)
            month = int(month_str)
            day = int(day_str)
            hour = int(hour_str) if hour_str is not None and hour_str != '' else None
        except ValueError:
            return JsonResponse({'error': 'Year, month, day, and hour must be valid integers.'}, status=400)

        # Create timezone-naive datetime objects
        start_datetime = datetime(year, month, day)
        
        if hour is not None:
            if not (0 <= hour <= 23):
                return JsonResponse({'error': 'Hour must be between 0 and 23.'}, status=400)
            start_datetime = datetime(year, month, day, hour)
            end_datetime = start_datetime + timedelta(hours=1)
        else:
            end_datetime = start_datetime + timedelta(days=1)

        # Filter logs
        logs = AttackLog.objects.filter(
            timestamp__gte=start_datetime,
            timestamp__lt=end_datetime
        ).exclude(attack='Normal').order_by('-timestamp')

        total_attacks = logs.count()

        # Prepare response
        logs_data = [
            {
                'timestamp': log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                'host_ip': log.host_ip,
                'destination_ip': log.destination_ip,
                'attack': log.attack
            } for log in logs
        ]

        return JsonResponse({
            'logs': logs_data,
            'total_attacks': total_attacks,
            'filter': {
                'year': year,
                'month': month,
                'day': day,
                'hour': hour
            }
        })

    except Exception as e:
        logger.error(f"Error fetching filtered attack logs: {e}", exc_info=True)
        return JsonResponse({'error': 'An internal server error occurred.'}, status=500)
    
def filtered_logs_view(request):
    """Renders the filtered logs template."""
    return render(request, 'filtered_logs.html')

