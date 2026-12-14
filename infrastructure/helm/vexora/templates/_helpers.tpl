{{- define "vexora.name" -}}{{ .Chart.Name }}{{- end -}}

{{- define "vexora.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}{{ .Release.Name | trunc 50 | trimSuffix "-" }}
{{- else -}}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" }}{{- end -}}
{{- end -}}

{{- define "vexora.labels" -}}
app.kubernetes.io/name: {{ include "vexora.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "vexora.selector" -}}
app.kubernetes.io/name: {{ include "vexora.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* Environment shared by the API, the worker and the migration job. */}}
{{- define "vexora.apiEnv" -}}
- name: VEXORA_ENVIRONMENT
  value: {{ .Values.config.environment | quote }}
- name: VEXORA_LOG_LEVEL
  value: {{ .Values.config.logLevel | quote }}
- name: VEXORA_COOKIE_SECURE
  value: "true"
- name: VEXORA_ENABLE_DOCS
  value: "false"
- name: VEXORA_TRUSTED_PROXIES
  value: {{ .Values.config.trustedProxies | toJson | quote }}
- name: VEXORA_LOGIN_RATE_LIMIT_PER_IP
  value: {{ .Values.config.loginRateLimitPerIp | quote }}
- name: VEXORA_LOGIN_RATE_LIMIT_PER_ACCOUNT
  value: {{ .Values.config.loginRateLimitPerAccount | quote }}
- name: VEXORA_SECRET_KEY
  valueFrom: { secretKeyRef: { name: {{ .Values.existingSecret }}, key: VEXORA_SECRET_KEY } }
- name: VEXORA_DATABASE_URL
  valueFrom: { secretKeyRef: { name: {{ .Values.existingSecret }}, key: VEXORA_DATABASE_URL } }
- name: VEXORA_REDIS_URL
  valueFrom: { secretKeyRef: { name: {{ .Values.existingSecret }}, key: VEXORA_REDIS_URL } }
- name: VEXORA_PREVIOUS_SECRET_KEYS
  valueFrom:
    secretKeyRef: { name: {{ .Values.existingSecret }}, key: VEXORA_PREVIOUS_SECRET_KEYS, optional: true }
{{- if .Values.sandbox.enabled }}
- name: VEXORA_SANDBOX_DIR
  value: /sandbox
{{- end }}
{{- end -}}

{{/* Shared job directory with the sandbox runner (api and worker), when enabled. */}}
{{- define "vexora.sandboxMount" -}}
{{- if .Values.sandbox.enabled }}
volumeMounts:
  - { name: sandbox, mountPath: /sandbox }
{{- end }}
{{- end -}}

{{- define "vexora.sandboxVolume" -}}
{{- if .Values.sandbox.enabled }}
volumes:
  - name: sandbox
    persistentVolumeClaim: { claimName: {{ .Values.sandbox.existingClaim }} }
{{- end }}
{{- end -}}

{{- define "vexora.apiImage" -}}
{{ .Values.image.api.repository }}:{{ .Values.image.api.tag }}
{{- end -}}
