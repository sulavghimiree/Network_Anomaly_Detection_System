from django.db import models

# Create your models here.

class AttackLog(models.Model):
    device_id = models.CharField(max_length=100, default='1')
    host_ip = models.GenericIPAddressField()
    destination_ip = models.GenericIPAddressField()
    attack = models.CharField(max_length=100)
    timestamp = models.DateTimeField()

    def __str__(self):
        return f"{self.attack} from {self.host_ip} to {self.destination_ip} at {self.timestamp}"
    

# models.py
from django.db import models
import ipaddress

# ... your existing AttackLog model ...

class BlockedIP(models.Model):
    """
    Model to represent an IP address blocked via the dashboard.
    Stores information from the Block IP modal and can be used
    for tracking and potentially unblocking.
    """
    # --- Choices for Duration ---
    DURATION_CHOICES = [
        (1, '1 Hour'),
        (24, '24 Hours'),
        (168, '1 Week'),   # 7 * 24
        (720, '1 Month'),  # 30 * 24 (approx)
        (0, 'Permanent'),  # Using 0 to represent permanent
    ]
    
    # --- Model Fields ---
    ip_address = models.GenericIPAddressField(
        help_text="The IP address to be blocked."
    )
    
    duration = models.IntegerField(
        choices=DURATION_CHOICES,
        default=1, # Default to 1 hour
        help_text="The duration for which the IP should be blocked."
    )
    
    reason = models.TextField(
        blank=True,
        null=True, # Allow reason to be optional
        help_text="The reason for blocking the IP address."
    )
    
    blocked_at = models.DateTimeField(
        auto_now_add=True,
        help_text="The timestamp when the IP was blocked."
    )
    
    # Optional: If you are *also* storing the actual Windows Firewall rule name
    # rule_name = models.CharField(
    #     max_length=255,
    #     blank=True,
    #     null=True,
    #     unique=True, # Rule names should be unique
    #     help_text="The name of the corresponding firewall rule (if applicable)."
    # )
    
    # Optional: Add a field for manual vs. auto-block if needed
    # blocked_via = models.CharField(
    #     max_length=50,
    #     choices=[('manual', 'Manual Block'), ('auto', 'Automatic Block')],
    #     default='manual',
    #     help_text="How the IP was blocked."
    # )

    def __str__(self):
        duration_label = dict(self.DURATION_CHOICES).get(self.duration, "Unknown")
        return f"{self.ip_address} (Blocked {duration_label} on {self.blocked_at.strftime('%Y-%m-%d %H:%M')})"

    def is_permanent(self):
        """Check if the block is permanent."""
        return self.duration == 0

    class Meta:
        # Ensure an IP isn't blocked multiple times (or handle duplicates as needed)
        # unique_together = ('ip_address',) # Uncomment if one entry per IP is desired
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"
        # Order by most recently blocked first
        ordering = ['-blocked_at']
