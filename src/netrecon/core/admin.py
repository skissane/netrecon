from django.contrib import admin

from netrecon.core.models import Jurisdiction, SchoolTerm

admin.site.register(Jurisdiction)


@admin.register(SchoolTerm)
class SchoolTermAdmin(admin.ModelAdmin[SchoolTerm]):
    list_display = ("jurisdiction", "year", "term", "start_date", "end_date")
    ordering = ("-year", "jurisdiction__code", "term")
    list_select_related = ("jurisdiction",)
