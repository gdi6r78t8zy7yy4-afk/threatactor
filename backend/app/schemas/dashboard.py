"""Widget registry + dashboard layout API contracts (P5-04)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, model_validator


class WidgetRow(BaseModel):
    key: str
    title: str
    description: str | None
    default_w: int
    default_h: int
    schema_version: int
    config: dict[str, Any]


class WidgetPage(BaseModel):
    total: int
    items: list[WidgetRow]


class LayoutTile(BaseModel):
    # 12-column grid is the react-grid-layout convention; bounds enforced here so bad
    # geometry never reaches storage.
    widget_key: str
    x: int = Field(ge=0)
    y: int = Field(ge=0)
    w: int = Field(default=4, ge=1, le=12)
    h: int = Field(default=3, ge=1, le=12)


class LayoutPut(BaseModel):
    layout: list[LayoutTile] = Field(max_length=24)
    expected_version: int = Field(ge=0)

    @model_validator(mode="after")
    def _no_duplicate_widgets(self) -> LayoutPut:
        keys = [t.widget_key for t in self.layout]
        dupes = sorted({k for k in keys if keys.count(k) > 1})
        if dupes:
            raise ValueError(f"widget_key repeated in layout: {', '.join(dupes)}")
        return self


class LayoutResponse(BaseModel):
    layout: list[LayoutTile]
    version: int
