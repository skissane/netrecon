from datetime import timedelta
from typing import Any, override
from zoneinfo import available_timezones

from django import forms
from django.contrib import admin
from django.contrib.auth.models import User
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import QuerySet
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.template.defaultfilters import pluralize
from django.template.response import TemplateResponse
from django.urls import URLPattern, path
from django.utils import timezone
from django.utils.html import format_html

from netrecon.cloudflare import published
from netrecon.core import api_tokens, school_import
from netrecon.core.models import APIToken, Jurisdiction, PublishedApp, PublishedAppPath, School, SchoolTerm

admin.site.register(Jurisdiction)


@admin.register(SchoolTerm)
class SchoolTermAdmin(admin.ModelAdmin[SchoolTerm]):
    list_display = ("jurisdiction", "year", "term", "start_date", "end_date")
    ordering = ("-year", "jurisdiction__code", "term")
    list_select_related = ("jurisdiction",)

    @override
    def get_urls(self) -> list[URLPattern]:
        return [
            path("import/", self.admin_site.admin_view(self.import_view), name="core_schoolterm_import"),
            *super().get_urls(),
        ]

    def import_view(self, request: HttpRequest) -> HttpResponse:
        if not self.has_add_permission(request) or not self.has_change_permission(request):
            raise PermissionDenied
        context = {**self.admin_site.each_context(request), "opts": self.model._meta, "title": "Import school terms"}
        form = school_import.ImportForm()
        if request.method == "POST" and "confirm" in request.POST:
            try:
                code, year = school_import.confirm(request)
            except ValidationError as exc:
                context["error"] = exc.messages[0]
            else:
                self.message_user(request, f"Imported four school terms for {code} {year}.")
                return redirect("admin:core_schoolterm_changelist")
        elif request.method == "POST":
            form = school_import.ImportForm(request.POST, request.FILES)
            if form.is_valid():
                region = form.cleaned_data["jurisdiction"]
                terms = form.cleaned_data["terms"]
                context.update(
                    token=school_import.preview(request, region, terms),
                    region=region,
                    year=terms[1][0].year,
                    terms=sorted(terms.items()),
                )
        return TemplateResponse(request, "admin/core/schoolterm/import.html", {**context, "form": form})


def time_zone_choices() -> list[tuple[str, str]]:
    return [(zone, zone) for zone in sorted(available_timezones())]


class SchoolForm(forms.ModelForm[School]):
    class Meta:
        model = School
        fields = ("name", "jurisdiction", "time_zone", "start_time", "end_time")
        widgets = {"time_zone": forms.Select(choices=time_zone_choices())}


@admin.register(School)
class SchoolAdmin(admin.ModelAdmin[School]):
    form = SchoolForm
    list_display = ("name", "jurisdiction", "time_zone", "start_time", "end_time")
    list_filter = ("jurisdiction",)
    search_fields = ("name",)


class PublishedAppForm(forms.ModelForm[PublishedApp]):
    """Edits the app's service token paths as lines, beside its service tokens."""

    token_paths = forms.CharField(
        label="Limit to paths",
        widget=forms.Textarea(attrs={"rows": 3}),
        required=False,
        help_text="Paths the service tokens reach, e.g. /api/worker, one per line, each with everything under it."
        " Blank: the whole hostname.",
    )

    class Meta:
        model = PublishedApp
        fields = ("name", "hostname", "port", "origin", "allowed_emails", "aud", "enabled", "service_token_names")

    @override
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            self.fields["token_paths"].initial = "\n".join(p.path for p in self.instance.token_paths.all())

    @override
    def clean(self) -> dict[str, Any]:
        super().clean()
        cleaned = self.cleaned_data
        lines = [line.strip() for line in cleaned.get("token_paths", "").splitlines() if line.strip()]
        tokens = [line for line in cleaned.get("service_token_names", "").splitlines() if line.strip()]
        try:
            paths = published.clean_paths([published.TokenPath(line) for line in lines], tokens)
        except published.AppError as e:
            self.add_error("token_paths", str(e))
        else:
            cleaned["token_paths"] = [path.path for path in paths]
        return cleaned

    def save_paths(self) -> None:
        """Adds and removes the app's paths, keeping the AUDs of those it keeps."""
        wanted = self.cleaned_data["token_paths"]
        self.instance.token_paths.exclude(path__in=wanted).delete()
        existing = set(self.instance.token_paths.values_list("path", flat=True))
        PublishedAppPath.objects.bulk_create(
            PublishedAppPath(app=self.instance, path=path) for path in wanted if path not in existing
        )


@admin.register(PublishedApp)
class PublishedAppAdmin(admin.ModelAdmin[PublishedApp]):
    form = PublishedAppForm
    list_display = ("name", "hostname", "port", "origin", "allowed", "enabled")
    list_filter = ("enabled",)
    search_fields = ("name", "hostname")
    readonly_fields = ("path_auds",)
    fieldsets = (
        (
            None,
            {
                "fields": ("name", "hostname", "port", "origin", "allowed_emails", "aud", "enabled"),
                "description": format_html(
                    "Puts another web app on netrecon's host behind a Cloudflare login."
                    " Saving doesn't change Cloudflare: to publish, run <code>{}</code>"
                    " in a netrecon checkout on your workstation.",
                    "uv run netrecon-cf apply --ssh HOST",
                ),
            },
        ),
        ("Service tokens", {"fields": ("service_token_names", "token_paths", "path_auds")}),
    )

    @override
    def save_related(self, request: HttpRequest, form: Any, formsets: Any, change: bool) -> None:
        super().save_related(request, form, formsets, change)
        form.save_paths()

    @admin.display(description="Path AUDs")
    def path_auds(self, app: PublishedApp) -> str:
        """Each path's Access application's AUD, which netrecon-cf apply fills in."""
        return "\n".join(f"{p.path} {p.aud or '-'}" for p in app.token_paths.all()) or "-"

    @admin.display(description="Allowed emails")
    def allowed(self, app: PublishedApp) -> str:
        return ", ".join(app.emails)


class APITokenCreateForm(forms.Form):
    name = forms.CharField(max_length=100, help_text="What the token is for.")
    scope = forms.ChoiceField(
        choices=APIToken.Scope, initial=APIToken.Scope.READ, help_text="The API has no write endpoints yet."
    )
    days = forms.IntegerField(
        min_value=1, max_value=api_tokens.MAX_DAYS, initial=api_tokens.DEFAULT_DAYS, help_text="Days until it expires."
    )


@admin.register(APIToken)
class APITokenAdmin(admin.ModelAdmin[APIToken]):
    """Superuser-only list of API tokens, which can revoke them, with a page
    that creates one (``create_view``).

    The usual add page is off, as it has nowhere to show the new token, which
    isn't stored: ``create_view`` shows it once, in the response to the POST
    that made it, and never again.
    """

    change_list_template = "admin/core/apitoken/change_list.html"
    list_display = ("name", "user", "scope", "created_at", "expires_at", "revoked_at")
    list_filter = ("scope",)
    list_select_related = ("user",)
    actions = ("revoke_selected",)

    @override
    def has_module_permission(self, request: HttpRequest) -> bool:
        return request.user.is_active and request.user.is_superuser

    @override
    def has_view_permission(self, request: HttpRequest, obj: APIToken | None = None) -> bool:
        return request.user.is_active and request.user.is_superuser

    @override
    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    @override
    def has_change_permission(self, request: HttpRequest, obj: APIToken | None = None) -> bool:
        return False

    @override
    def has_delete_permission(self, request: HttpRequest, obj: APIToken | None = None) -> bool:
        # Revoke instead, which keeps the record.
        return False

    @override
    def get_urls(self) -> list[URLPattern]:
        return [
            path("create/", self.admin_site.admin_view(self.create_view), name="core_apitoken_create"),
            *super().get_urls(),
        ]

    def create_view(self, request: HttpRequest) -> HttpResponse:
        """A form for a new token for the logged-in superuser, which, once
        posted, shows the token once."""
        if not self.has_view_permission(request):
            raise PermissionDenied
        form = APITokenCreateForm(request.POST or None)
        context = {
            **self.admin_site.each_context(request),
            "title": "Create API token",
            "opts": self.opts,
            "form": form,
        }
        if request.method == "POST" and form.is_valid():
            assert isinstance(request.user, User)  # a superuser, as checked above
            row, token = api_tokens.create_token(
                request.user,
                form.cleaned_data["name"],
                scope=form.cleaned_data["scope"],
                expires_at=timezone.now() + timedelta(days=form.cleaned_data["days"]),
            )
            context.update(title="API token created", row=row, token=token)
        # admin_view's never_cache adds Cache-Control: no-store, so no cache
        # keeps the token.
        return TemplateResponse(request, "admin/core/apitoken/create.html", context)

    @admin.action(description="Revoke selected API tokens", permissions=["view"])
    def revoke_selected(self, request: HttpRequest, queryset: QuerySet[APIToken]) -> None:
        revoked = sum(api_tokens.revoke(row) for row in queryset)
        self.message_user(request, f"Revoked {revoked} token{pluralize(revoked)}.")
