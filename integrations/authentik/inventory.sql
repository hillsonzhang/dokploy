-- Run with a role granted SELECT on only the columns used below.
SELECT d.host, COALESCE(d.path, '/'), d.https, d."customEntrypoint",
       CASE d."domainType"
           WHEN 'application' THEN a."serverId"
           WHEN 'compose' THEN c."serverId"
           WHEN 'preview' THEN pa."serverId"
       END AS server_id,
       CASE d."domainType"
           WHEN 'application' THEN 'application:' || a."applicationId"
           WHEN 'compose' THEN 'compose:' || c."composeId" || ':' || d."serviceName"
           WHEN 'preview' THEN 'preview:' || p."previewDeploymentId"
       END AS owner
FROM "domain" d
LEFT JOIN "application" a ON a."applicationId" = d."applicationId"
LEFT JOIN "compose" c ON c."composeId" = d."composeId"
LEFT JOIN "preview_deployments" p
       ON p."previewDeploymentId" = d."previewDeploymentId"
       OR (d."previewDeploymentId" IS NULL AND p."domainId" = d."domainId")
LEFT JOIN "application" pa ON pa."applicationId" = p."applicationId"
WHERE d.enabled;
