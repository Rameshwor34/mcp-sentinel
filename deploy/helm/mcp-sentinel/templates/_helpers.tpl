{{- define "sentinel.name" -}}
{{- printf "%s-mcp-sentinel" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "sentinel.selector" -}}
app.kubernetes.io/name: mcp-sentinel
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
{{- define "sentinel.image" -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}
{{- fail "image.digest must be sha256: followed by 64 lowercase hexadecimal digits" -}}
{{- end -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else if .Values.image.requireDigest -}}
{{- fail "Set image.digest to a verified SHA-256 digest" -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository .Values.image.tag -}}
{{- end -}}
{{- end -}}
