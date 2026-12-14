{{- define "byward.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "byward.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "byward.selectorLabels" -}}
app.kubernetes.io/name: {{ include "byward.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "byward.labels" -}}
{{ include "byward.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{/* The image, by digest when the release set one. */}}
{{- define "byward.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default (printf "v%s" .Chart.AppVersion)) -}}
{{- end -}}
{{- end -}}

{{/* The IdP's setting prefix: BYWARD_ENTRA for entra, BYWARD_OIDC for oidc and its presets. */}}
{{- define "byward.idpPrefix" -}}
{{- if eq .Values.idp.provider "entra" -}}BYWARD_ENTRA{{- else -}}BYWARD_OIDC{{- end -}}
{{- end -}}

{{/* The IdP credential, as "secretName|key|setting": the Secret, its key and the *_FILE setting; empty when none is set. */}}
{{- define "byward.idpCredential" -}}
{{- $p := include "byward.idpPrefix" . -}}
{{- with .Values.idp -}}
{{- if .clientSecret.secretName -}}
{{- printf "%s|%s|%s_CLIENT_SECRET_FILE" .clientSecret.secretName .clientSecret.key $p -}}
{{- else if .clientCertificate.secretName -}}
{{- printf "%s|%s|BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE" .clientCertificate.secretName .clientCertificate.key -}}
{{- else if .clientKey.secretName -}}
{{- printf "%s|%s|BYWARD_OIDC_CLIENT_KEY_FILE" .clientKey.secretName .clientKey.key -}}
{{- end -}}
{{- end -}}
{{- end -}}
