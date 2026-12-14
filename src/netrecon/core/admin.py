from typing import override
from zoneinfo import available_timezones

from django import forms
from django.contrib import admin
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import URLPattern, path

from netrecon.core import school_import
from netrecon.core.models import Jurisdiction, School, SchoolTerm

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
