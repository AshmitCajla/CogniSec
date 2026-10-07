{{- define "cs.env" -}}
- { name: NGFW_ENV, value: {{ .Values.config.env | quote }} }
- { name: NGFW_STATE, value: "redis" }
- { name: NGFW_BUS, value: "redis" }
- { name: REDIS_URL, value: {{ .Values.redis.url | default "redis://cognisecure-redis:6379/0" | quote }} }
- { name: NGFW_MODE, value: {{ .Values.config.mode | quote }} }
- { name: NGFW_BACKEND, value: {{ .Values.config.backend | quote }} }
- { name: NGFW_SEGMENTATION, value: {{ .Values.config.segmentation | quote }} }
- { name: JSON_LOGS, value: {{ .Values.config.jsonLogs | quote }} }
- name: JWT_SECRET
  valueFrom: { secretKeyRef: { name: cognisecure-secrets, key: jwtSecret } }
- name: BOOTSTRAP_ADMIN
  valueFrom: { secretKeyRef: { name: cognisecure-secrets, key: bootstrapAdmin } }
{{- end -}}
