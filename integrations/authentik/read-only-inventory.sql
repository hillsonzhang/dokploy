-- Run in Dokploy's database as its database administrator. Set a password or
-- configure certificate authentication out of band and restrict pg_hba/network
-- access to the gateway. Connect with TLS verification where supported.
CREATE ROLE dokploy_ingress_inventory LOGIN;
GRANT USAGE ON SCHEMA public TO dokploy_ingress_inventory;
GRANT SELECT ("domainId", host, path, https, "customEntrypoint", "domainType",
              "applicationId", "composeId", "serviceName", "previewDeploymentId", enabled)
    ON public."domain" TO dokploy_ingress_inventory;
GRANT SELECT ("applicationId", "serverId") ON public."application" TO dokploy_ingress_inventory;
GRANT SELECT ("composeId", "serverId") ON public."compose" TO dokploy_ingress_inventory;
GRANT SELECT ("previewDeploymentId", "domainId", "applicationId")
    ON public."preview_deployments" TO dokploy_ingress_inventory;
ALTER ROLE dokploy_ingress_inventory SET default_transaction_read_only = on;
