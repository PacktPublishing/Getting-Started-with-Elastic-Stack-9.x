# Generating Kibana encryption keys

Run the key generation tool on the Kibana host (default package install path):

```bash
sudo /usr/share/kibana/bin/kibana-encryption-keys generate
```

Add the generated settings to the end of `kibana.yml`, then restart Kibana:

```bash
sudo systemctl stop kibana
sudo systemctl start kibana
```

Example output:

```
## Kibana Encryption Key Generation Utility

The 'generate' command guides you through the process of setting encryption keys for:

xpack.encryptedSavedObjects.encryptionKey
    Used to encrypt stored objects such as dashboards and visualizations
    https://www.elastic.co/guide/en/kibana/current/xpack-security-secure-saved-objects.html#xpack-security-secure-saved-objects

xpack.reporting.encryptionKey
    Used to encrypt saved reports
    https://www.elastic.co/guide/en/kibana/current/reporting-settings-kb.html#general-reporting-settings

xpack.security.encryptionKey
    Used to encrypt session information
    https://www.elastic.co/guide/en/kibana/current/security-settings-kb.html#security-session-and-cookie-settings


Already defined settings are ignored and can be regenerated using the --force flag.  Check the documentation links for instructions on how to rotate encryption keys.
Definitions should be set in the kibana.yml used configure Kibana.

Settings:
xpack.encryptedSavedObjects.encryptionKey: <generated_32_character_key>
xpack.reporting.encryptionKey: <generated_32_character_key>
xpack.security.encryptionKey: <generated_32_character_key>
```
