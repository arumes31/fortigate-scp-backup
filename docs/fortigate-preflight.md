# Prepare the FortiGate

[Back to the README](../README.md)

### 1. Prepare the FortiGate

1. **FortiGate SSH & SCP Access** — enable SCP backups on the target FortiGate:
   ```txt
   config system global
       set admin-scp enable
   end
   ```
2. **SCP User Account & Profile** — create a dedicated profile and administrator with read access to the system configuration:
   ```txt
   config system accprofile
       edit "scp-profile"
           set comments "Access profile for FortiSafe backups"
           set secfabgrp read
           set ftviewgrp read
           set authgrp read
           set sysgrp custom
           set netgrp read
           set loggrp read
           set fwgrp read
           set vpngrp read
           set utmgrp read
           set wifi read
           set cli-diagnose enable
           set cli-get enable
           set cli-show enable
           set cli-exec enable
           set cli-config enable
           config sysgrp-permission
               set admin read-write
               set upd read
               set cfg read
               set mnt read
           end
       next
   end

   config system admin
       edit "scpuser"
           set accprofile "scp-profile"
           set password <YOUR_SECURE_PASSWORD>
       next
   end
   ```
3. **PostgreSQL** — a reachable PostgreSQL database for the main store. The bundled Compose files include one; point `PG_*` at your own if you already run Postgres.
