{{/*
Common helpers for PMSS chart.
*/}}

{{- define "pmss.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pmss.fullname" -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pmss.labels" -}}
app.kubernetes.io/name: {{ include "pmss.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: pmss
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "pmss.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pmss.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Render a service's full image reference.
Usage: {{ include "pmss.image" (dict "svc" .svc "global" .Values.global) }}
*/}}
{{- define "pmss.image" -}}
{{- printf "%s/%s:%s" .global.imageRegistry .svc.image .svc.tag -}}
{{- end -}}

{{/*
Shared env vars for every backend service.
*/}}
{{- define "pmss.backendEnv" -}}
- name: SPRING_PROFILES_ACTIVE
  value: kubernetes
- name: SPRING_DATASOURCE_URL
  value: "jdbc:postgresql://{{ if .Values.postgres.internal }}{{ .Release.Name }}-postgres{{ else }}{{ .Values.externalDatabase.host }}{{ end }}:{{ .Values.postgres.port }}/{{ .Values.postgres.database }}"
- name: SPRING_DATASOURCE_USERNAME
  value: {{ if .Values.postgres.internal }}{{ .Values.postgres.username }}{{ else }}{{ .Values.externalDatabase.username }}{{ end }}
- name: SPRING_DATASOURCE_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ if .Values.postgres.internal }}{{ .Release.Name }}-secrets{{ else }}{{ .Values.externalDatabase.existingSecret }}{{ end }}
      key: db-password
- name: SPRING_DATA_REDIS_HOST
  value: "{{ if .Values.redis.internal }}{{ .Release.Name }}-redis{{ else }}{{ .Values.externalRedis.host }}{{ end }}"
- name: SPRING_DATA_REDIS_PORT
  value: "{{ .Values.redis.port }}"
- name: SPRING_KAFKA_BOOTSTRAP_SERVERS
  value: "{{ if .Values.kafka.internal }}{{ .Release.Name }}-kafka:{{ .Values.kafka.port }}{{ else }}{{ .Values.externalKafka.bootstrapServers }}{{ end }}"
- name: MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE
  value: "health,info,prometheus,metrics"
- name: PMSS_JWT_SIGNING_KEY_PATH
  value: /var/lib/pmss/jwt-signing-key.pem
- name: PMSS_CONFIG_SIGNING_KEY_PATH
  value: /var/lib/pmss/config-signing-key.pem
- name: PMSS_HMAC_SALT
  valueFrom:
    secretKeyRef:
      name: {{ .Release.Name }}-secrets
      key: hmac-salt
{{- end -}}

{{- define "pmss.signingKeyVolumes" -}}
- name: jwt-signing-key
  secret:
    secretName: {{ .Values.signingKeys.jwtSecretName }}
    defaultMode: 0400
- name: config-signing-key
  secret:
    secretName: {{ .Values.signingKeys.configSecretName }}
    defaultMode: 0400
- name: tmp
  emptyDir: {}
{{- end -}}

{{- define "pmss.signingKeyMounts" -}}
- name: jwt-signing-key
  mountPath: /var/lib/pmss/jwt-signing-key.pem
  subPath: {{ .Values.signingKeys.jwtSecretKey }}
  readOnly: true
- name: config-signing-key
  mountPath: /var/lib/pmss/config-signing-key.pem
  subPath: {{ .Values.signingKeys.configSecretKey }}
  readOnly: true
- name: tmp
  mountPath: /tmp
{{- end -}}
