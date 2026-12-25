// Adapted from Zed Industries GPUI examples/input.rs, licensed under Apache License, Version 2.0.
#![cfg_attr(target_family = "wasm", no_main)]


use std::ops::Range;
use gpui::{actions,
    App, Bounds, ClipboardItem, Context, CursorStyle, Element, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, FocusHandle, Focusable, GlobalElementId, LayoutId, MouseButton,
    MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point, ShapedLine, SharedString,
    Style, TextRun, UTF16Selection, UnderlineStyle, Window, div, fill, hsla, point, prelude::*,
    px, relative, rgb, rgba, size,
};
use unicode_segmentation::UnicodeSegmentation;

actions!(
    text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        ShowCharacterPalette,
        Paste,
        Cut,
        Copy,
        Quit,
    ]
);

fn clamp_char_boundary(text: &str, offset: usize) -> usize {
    let mut o = offset.min(text.len());
    while o > 0 && !text.is_char_boundary(o) {
        o -= 1;
    }
    o
}

fn sanitize_range(text: &str, range: Range<usize>) -> Range<usize> {
    let a = clamp_char_boundary(text, range.start);
    let b = clamp_char_boundary(text, range.end);
    if b < a { a..a } else { a..b }
}

fn normalize_ranges_for(
    text: &str,
    sel: Range<usize>,
    marked: Option<Range<usize>>,
) -> (Range<usize>, Option<Range<usize>>, bool) {
    let start = clamp_char_boundary(text, sel.start);
    let end = clamp_char_boundary(text, sel.end);
    let (norm_sel, reversed) = if end < start {
        (start..start, false)
    } else {
        (start..end, false)
    };
    let norm_marked = marked.and_then(|m| {
        let mr = sanitize_range(text, m);
        if mr.start < mr.end { Some(mr) } else { None }
    });
    (norm_sel, norm_marked, reversed)
}

fn replace_range_safely(text: &str, range: Range<usize>, new_text: &str) -> (String, Range<usize>) {
    let r = sanitize_range(text, range);
    let mut out = String::with_capacity(text.len() + new_text.len());
    out.push_str(&text[..r.start]);
    out.push_str(new_text);
    out.push_str(&text[r.end..]);
    let cursor = r.start + new_text.len();
    (out, cursor..cursor)
}

pub struct TextInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
    pub masked: bool,
}

impl TextInput {
    pub fn new(placeholder: impl Into<SharedString>, masked: bool, cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: "".into(),
            placeholder: placeholder.into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
            masked,
        }
    }

    pub fn value(&self) -> String {
        self.content.to_string()
    }

    pub fn set_text(&mut self, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.content = text.to_string().into();
        let len = self.content.len();
        self.selected_range = len..len;
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        self.last_bounds = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn normalize_ranges(&mut self) {
        let (sel, marked, rev) = normalize_ranges_for(
            &self.content,
            self.selected_range.clone(),
            self.marked_range.clone(),
        );
        self.selected_range = sel;
        self.marked_range = marked;
        self.selection_reversed = rev;
    }

    fn mask_index(&self, byte_offset: usize) -> usize {
        let safe = clamp_char_boundary(&self.content, byte_offset);
        self.content[..safe].chars().count() * '•'.len_utf8()
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx)
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx)
        }
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
        self.select_to(self.content.len(), window, cx)
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), window, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        self.normalize_ranges();
        if self.marked_range.is_none() && self.selected_range.is_empty() {
            let cur = self.cursor_offset();
            let prev = self.previous_boundary(cur);
            if cur == prev {
                window.play_system_bell();
                return;
            }
            self.selected_range = prev..cur;
            self.selection_reversed = false;
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        self.normalize_ranges();
        if self.marked_range.is_none() && self.selected_range.is_empty() {
            let cur = self.cursor_offset();
            let next = self.next_boundary(cur);
            if cur == next {
                window.play_system_bell();
                return;
            }
            self.selected_range = cur..next;
            self.selection_reversed = false;
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.is_selecting = true;
        window.request_virtual_keyboard();

        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), window, cx)
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text.replace("\n", " "), window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        self.normalize_ranges();
        if !self.selected_range.is_empty() {
            if let Some(slice) = self.content.get(self.selected_range.clone()) {
                cx.write_to_clipboard(ClipboardItem::new_string(slice.to_string()));
            }
        }
    }
    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        self.normalize_ranges();
        if !self.selected_range.is_empty() {
            if let Some(slice) = self.content.get(self.selected_range.clone()) {
                cx.write_to_clipboard(ClipboardItem::new_string(slice.to_string()));
                self.replace_text_in_range(None, "", window, cx);
            }
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        let offset = clamp_char_boundary(&self.content, offset);
        self.selected_range = offset..offset;
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify()
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }

        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return clamp_char_boundary(&self.content, self.cursor_offset());
        };
        if line.text != self.content {
            return clamp_char_boundary(&self.content, self.cursor_offset());
        }
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        clamp_char_boundary(&self.content, line.closest_index_for_x(position.x - bounds.left()))
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        let offset = clamp_char_boundary(&self.content, offset);
        if self.selection_reversed {
            self.selected_range.start = offset
        } else {
            self.selected_range.end = offset
        };
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify()
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;

        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }

        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;

        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }

        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        let offset = clamp_char_boundary(&self.content, offset);
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        let offset = clamp_char_boundary(&self.content, offset);
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }

}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.normalize_ranges();
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());

        let (next_content, next_sel) = replace_range_safely(&self.content, range, new_text);
        self.content = next_content.into();
        self.selected_range = next_sel;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let safe_range = sanitize_range(&self.content, range);
        let range_start = safe_range.start;

        let (next_content, next_sel) = replace_range_safely(&self.content, safe_range, new_text);
        self.content = next_content.into();
        if !new_text.is_empty() {
            self.marked_range = Some(range_start..range_start + new_text.len());
        } else {
            self.marked_range = None;
        }
        let insertion_start_utf16 = self.offset_to_utf16(range_start);
        let inserted_length_utf16 = new_text.encode_utf16().count();
        self.selected_range = new_selected_range_utf16
            .map(|selected| {
                self.range_from_utf16(
                    &(insertion_start_utf16 + selected.start.min(inserted_length_utf16)
                        ..insertion_start_utf16 + selected.end.min(inserted_length_utf16)),
                )
            })
            .unwrap_or(next_sel);
        self.normalize_ranges();
        self.selection_reversed = false;

        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        Some(Bounds::from_corners(
            point(
                bounds.left() + last_layout.x_for_index(range.start),
                bounds.top(),
            ),
            point(
                bounds.left() + last_layout.x_for_index(range.end),
                bounds.bottom(),
            ),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, cx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        point: gpui::Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;

        if last_layout.text != self.content {
            return None;
        }
        let utf8_index = last_layout.closest_index_for_x(line_point.x);
        Some(self.offset_to_utf16(utf8_index))
    }
}

struct TextElement {
    input: Entity<TextInput>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let raw_content = input.content.clone();
        let masked = input.masked;
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let style = window.text_style();

        let display_text: SharedString = if raw_content.is_empty() {
            input.placeholder.clone()
        } else if masked {
            raw_content.chars().map(|_| '•').collect::<String>().into()
        } else {
            raw_content.clone().into()
        };
        let text_color = if raw_content.is_empty() { hsla(0.6, 0.15, 0.65, 0.75) } else { style.color };

        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if !masked {
            if let Some(marked_range) = input.marked_range.as_ref() {
                vec![
                    TextRun { len: marked_range.start, ..run.clone() },
                    TextRun {
                        len: marked_range.end - marked_range.start,
                        underline: Some(UnderlineStyle { color: Some(run.color), thickness: px(1.0), wavy: false }),
                        ..run.clone()
                    },
                    TextRun { len: display_text.len().saturating_sub(marked_range.end), ..run },
                ]
                .into_iter()
                .filter(|r| r.len > 0)
                .collect()
            } else {
                vec![run]
            }
        } else {
            vec![run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window.text_system().shape_line(display_text, font_size, &runs, None);

        let cursor_disp = if masked { self.input.read(cx).mask_index(cursor) } else { cursor };
        let sel_s = if masked { self.input.read(cx).mask_index(selected_range.start) } else { selected_range.start };
        let sel_e = if masked { self.input.read(cx).mask_index(selected_range.end) } else { selected_range.end };
        let cursor_pos = line.x_for_index(cursor_disp);
        let (selection, cursor) = if selected_range.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(point(bounds.left() + cursor_pos, bounds.top()), size(px(2.), bounds.bottom() - bounds.top())),
                    gpui::blue(),
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(bounds.left() + line.x_for_index(sel_s), bounds.top()),
                        point(bounds.left() + line.x_for_index(sel_e), bounds.bottom()),
                    ),
                    rgba(0x3b82f640),
                )),
                None,
            )
        };
        PrepaintState {
            line: Some(line),
            cursor,
            selection,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if let Some(selection) = prepaint.selection.take() {
            window.paint_quad(selection)
        }
        let line = prepaint.line.take().unwrap();
        line.paint(
            bounds.origin,
            window.line_height(),
            gpui::TextAlign::Left,
            None,
            window,
            cx,
        )
        .unwrap();

        if focus_handle.is_focused(window) {
            if let Some(cursor) = prepaint.cursor.take() {
                window.paint_quad(cursor);
            }
        }

        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(line);
            input.last_bounds = Some(bounds);
        });
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus_handle(cx).is_focused(window);
        div()
            .flex()
            .key_context("TextInput")
            .track_focus(&self.focus_handle(cx))
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .h(px(36.))
            .w_full()
            .px(px(11.))
            .bg(gpui::rgba(0xffffff12))
            .border_1()
            .border_color(if focused { gpui::rgba(0x38bdf8b0) } else { gpui::rgba(0xffffff22) })
            .rounded_lg()
            .text_color(rgb(0xf1f5f9))
            .overflow_hidden()
            .line_height(px(22.))
            .text_size(px(13.))
            .child(
                div()
                    .h(px(22.))
                    .w_full()
                    .flex()
                    .overflow_hidden()
                    .items_center()
                    .child(TextElement { input: cx.entity() }),
            )
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_and_replace_never_panic_on_arbitrary_offsets() {
        let samples = ["华为网关测试", "hello 世界", "emoji😀🚀测试", "密码🔒AbCd", ""];
        for text in samples {
            for start in 0..=(text.len() + 40) {
                for end in [start, start.saturating_sub(3), start + 5, text.len() + 100, 0] {
                    let r = sanitize_range(text, start..end);
                    assert!(r.start <= r.end && r.end <= text.len());
                    assert!(text.is_char_boundary(r.start) && text.is_char_boundary(r.end));

                    let (out, sel) = replace_range_safely(text, start..end, "中x");
                    assert_eq!(sel.start, sel.end);
                    assert!(out.is_char_boundary(sel.start));
                    assert_eq!(sel.start, r.start + "中x".len());
                }
            }
        }
    }

    #[test]
    fn backspace_style_range_deletes_whole_grapheme() {
        let text = "网关A😀";
        let prev = text.grapheme_indices(true).rev().find_map(|(i, _)| (i < text.len()).then_some(i)).unwrap();
        let (out, sel) = replace_range_safely(text, prev..text.len(), "");
        assert_eq!(out, "网关A");
        assert_eq!(sel, 7..7);
    }

    #[test]
    fn fuzz_backspace_ime_selection_state_machine() {
        // Deterministic LCG so the regression test is reproducible without extra crates.
        let mut seed: u64 = 0x9e3779b97f4a7c15;
        let mut next_u32 = |bound: u32| -> u32 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((seed >> 33) as u32) % bound
        };

        let inserts = ["a", "中", "😀", "测试", "x y", "-", "京", ""];
        let mut content = String::from("中文测试ab😀网关");
        let mut sel = 3..5;
        let mut marked: Option<Range<usize>> = None;

        for _ in 0..5000 {
            match next_u32(8) {
                0 => {
                    // Simulate IME composition commit (replace_and_mark style)
                    let r = sanitize_range(&content, sel.clone());
                    let text = inserts[(next_u32(inserts.len() as u32)) as usize];
                    let (nc, nsel) = replace_range_safely(&content, r, text);
                    content = nc;
                    sel = nsel;
                    marked = if text.is_empty() { None } else { Some(sel.start.saturating_sub(text.len())..sel.start) };
                    // Mimic IME selected sub-range that may be odd UTF-16 offsets
                    let (s2, m2, _) = normalize_ranges_for(&content, sel.clone(), marked.clone());
                    sel = s2;
                    marked = m2;
                }
                1 => {
                    // backspace logic (mirrors TextInput::backspace with pure helpers)
                    let (s0, m0, _) = normalize_ranges_for(&content, sel.clone(), marked.clone());
                    sel = s0;
                    marked = m0;
                    if marked.is_none() && sel.is_empty() {
                        let cur = sel.end;
                        let prev = content.grapheme_indices(true).rev().find_map(|(i, _)| (i < cur).then_some(i)).unwrap_or(0);
                        if cur != prev {
                            sel = prev..cur;
                        }
                    }
                    let target = marked.clone().unwrap_or(sel.clone());
                    let (nc, nsel) = replace_range_safely(&content, target, "");
                    content = nc;
                    sel = nsel;
                    marked = None;
                }
                2 => {
                    // Random external range (stale click / IME set_selected_text_range)
                    let start = next_u32(content.len() as u32 + 60) as usize;
                    let end = next_u32(content.len() as u32 + 60) as usize;
                    sel = start..end;
                    let (s2, m2, _) = normalize_ranges_for(&content, sel, marked);
                    sel = s2;
                    marked = m2;
                }
                3 => {
                    let ms = next_u32(content.len() as u32 + 40) as usize;
                    let me = next_u32(content.len() as u32 + 40) as usize;
                    marked = Some(ms..me);
                    sel = (next_u32(30) as usize)..(next_u32(30) as usize);
                    let (s2, m2, _) = normalize_ranges_for(&content, sel, marked);
                    sel = s2;
                    marked = m2;
                }
                4 => {
                    // copy slice path via get
                    let r = sanitize_range(&content, sel.clone());
                    let _ = content.get(r);
                }
                _ => {
                    // insert random snippet at current selection
                    let text = inserts[(next_u32(inserts.len() as u32)) as usize];
                    let target = marked.clone().unwrap_or(sel.clone());
                    let (nc, nsel) = replace_range_safely(&content, target, text);
                    content = nc;
                    sel = nsel;
                    marked = None;
                }
            }

            assert!(sel.start <= sel.end && sel.end <= content.len());
            assert!(content.is_char_boundary(sel.start) && content.is_char_boundary(sel.end));
            if let Some(m) = &marked {
                assert!(m.start < m.end && m.end <= content.len());
                assert!(content.is_char_boundary(m.start) && content.is_char_boundary(m.end));
            }
        }
    }
}
