"""
IDA Pro plugin to simplify array resizing with keyboard shortcuts.

Author: Milankovo
License: MIT
"""

import logging
from typing import ClassVar

import idaapi

logger = logging.getLogger("array_helper")
logger.setLevel(logging.INFO)


def resize_array(ea, delta):
    flags = idaapi.get_flags(ea)
    if idaapi.is_code(flags) or idaapi.is_tail(flags) or idaapi.is_align(flags):
        return False

    if idaapi.is_unknown(flags):
        flags = idaapi.FF_BYTE

    if idaapi.is_struct(flags):
        ti = idaapi.opinfo_t()
        assert idaapi.get_opinfo(ti, ea, 0, flags), "get_opinfo() failed"
        itemsize = idaapi.get_data_elsize(ea, flags, ti)
        whole_size = idaapi.get_item_size(ea)
        assert whole_size % itemsize == 0
        itemsize = whole_size + itemsize * delta
        tid = ti.tid
    else:
        itemsize = idaapi.get_item_size(ea) + delta
        tid = idaapi.BADADDR
    if itemsize <= 0:
        logger.error("Invalid array size")
        return False

    return idaapi.create_data(ea, flags, itemsize, tid)


def make_array_to_next(ea, end=idaapi.BADADDR):
    """Create an array at `ea` reaching as far as IDA considers reasonable.

    Without an explicit `end`, calc_max_item_end() is what IDA's own array
    dialog offers as the maximal size: it stops at the first fixup, at a
    change in initialization, at the first named location and at the first
    referenced location, and clamps to the current segment.
    """
    flags = idaapi.get_flags(ea)
    if idaapi.is_code(flags) or idaapi.is_tail(flags) or idaapi.is_align(flags):
        return False

    if idaapi.is_unknown(flags):
        flags = idaapi.FF_BYTE

    ti = idaapi.opinfo_t()
    tid = ti.tid if idaapi.get_opinfo(ti, ea, 0, flags) else idaapi.BADADDR

    # get_data_elsize(), unlike get_item_size(), reports the element size of an
    # existing array, so re-running on an array grows it instead of treating
    # the whole array as a single element.
    elsize = idaapi.get_data_elsize(ea, flags, ti)
    if elsize <= 0:
        return False

    if end == idaapi.BADADDR:
        end = idaapi.calc_max_item_end(ea)

    nitems = (end - ea) // elsize
    if nitems < 1:
        logger.error("Cannot create an array at %08X", ea)
        return False

    return idaapi.create_data(ea, flags, elsize * nitems, tid)


# Stack frames and structures are both UDTs, edited through the same views.
# BWN_TILIST is the Local Types list, where a type expands into its members;
# BWN_TIL_VIEW is a single type opened in a tab of its own.
UDT_WIDGETS = (idaapi.BWN_FRAME, idaapi.BWN_TILIST, idaapi.BWN_TIL_VIEW)
UDT_WIDGET_IDS = idaapi.IWID_FRAME | idaapi.IWID_TILIST | idaapi.IWID_TIL_VIEW


def refresh_views():
    idaapi.request_refresh(UDT_WIDGET_IDS)
    idaapi.refresh_idaview_anyway()


def action_state(ctx):
    """Common enablement rule for every action in this plugin."""
    if ctx.widget_type in UDT_WIDGETS:
        # A type listing also has rows for the types themselves, which are no
        # place for an array.
        if udt_position(udt_type_ref(ctx)) is None:
            return idaapi.AST_DISABLE
        return idaapi.AST_ENABLE

    if ctx.widget_type != idaapi.BWN_DISASM:
        return idaapi.AST_DISABLE_FOR_WIDGET

    flags = idaapi.get_flags(ctx.cur_ea)
    if idaapi.is_code(flags) or idaapi.is_tail(flags) or idaapi.is_align(flags):
        return idaapi.AST_DISABLE
    return idaapi.AST_ENABLE


def udt_type_ref(ctx):
    """Get the til_type_ref_t for a stack frame / Local Types position.

    ctx.type_ref is normally filled in for type listing widgets; the place of
    the current viewer is used as a fallback.
    """
    tr = ctx.type_ref
    if tr is not None and tr.tif is not None and not tr.tif.empty():
        return tr

    place = idaapi.get_custom_viewer_place(ctx.widget, False)
    if not place:
        return None
    tiplace = idaapi.place_t.as_tiplace_t(place[0])
    if tiplace is None:
        return None

    tr = idaapi.til_type_ref_t()
    if not tiplace.fill_type_ref(tr, idaapi.get_viewer_user_data(ctx.widget)):
        return None
    return tr


def udt_position(tr):
    """Describe the array that could live at the cursor.

    Returns (tif, start, elem, nitems, end, udm) with offsets and sizes in
    bits, or None. On undefined bytes, which own no member, `udm` is None and
    `nitems` is 0.
    """
    if tr is None or tr.tif is None or not tr.is_udt() or not tr.is_writable:
        return None

    tif = tr.tif
    udt = idaapi.udt_type_data_t()
    if not tif.get_udt_details(udt):
        return None

    # A frame's tinfo_t is always detached, so it is edited through ida_frame.
    # A structure has to be re-fetched by ordinal for the edit to reach the til.
    if not tif.is_frame() and tr.ordinal:
        stored = idaapi.tinfo_t()
        if stored.get_numbered_type(idaapi.get_idati(), tr.ordinal):
            tif = stored

    # A structure reports its holes as synthetic gap members, a frame just
    # leaves them out. Either way undefined bytes are free space, not a member.
    udm = tr.udm if tr.on_member() and not tr.udm.is_gap() else None

    if udm is not None:
        start = udm.offset
        elem = udm.type.get_final_element()
        nelems = udm.type.get_array_nelems()
        nitems = nelems if nelems > 0 else 1
    else:
        # Start where the cursor is, so that a gap can be filled from the
        # middle, but never outside the gap should the offset be unreliable.
        start = int(tr.offset)
        gap = tr.udm if tr.on_member() else None
        if gap is not None and not gap.offset <= start < gap.offset + gap.size:
            start = gap.offset
        elif gap is None and not 0 <= start < tif.get_size() * 8:
            # The cursor is on the type itself rather than inside it, which a
            # type listing reports as an offset of BADADDR.
            return None
        elem = idaapi.tinfo_t(idaapi.BTF_BYTE)
        nitems = 0

    elsize = elem.get_size()
    if elsize is None or elsize <= 0 or elsize == idaapi.BADADDR:
        return None

    # Stop at the next real member, growing straight through any gap. In a
    # frame this also keeps us clear of the saved registers and the return
    # address, which are ordinary members.
    later = [m.offset for m in udt if m.offset > start and not m.is_gap()]
    end = min(later) if later else tif.get_size() * 8
    return tif, start, elem, nitems, end, udm


def apply_udt_array(tif, start, elem, nitems, udm):
    """Put an array of `nitems` x `elem` at bit offset `start` of `tif`.

    `udm` is the member being retyped, or None to define undefined bytes.
    """
    new_type = elem
    if nitems != 1:
        new_type = idaapi.tinfo_t()
        if not new_type.create_array(elem, nitems):
            return False

    # Retyping an array down to a single element is reported as successful but
    # ignored, so such a member is replaced rather than retyped.
    collapsing = udm is not None and nitems == 1 and udm.size != new_type.get_size() * 8

    if tif.is_frame():
        pfn = idaapi.get_func(tif.get_frame_func())
        if pfn is None:
            return False
        offset = start // 8
        if udm is None:
            # An empty name lets IDA derive one from the offset.
            return idaapi.add_frame_member(pfn, "", offset, new_type)
        if collapsing:
            name = "" if idaapi.is_dummy_member_name(udm.name) else udm.name
            idaapi.delete_frame_members(pfn, offset, offset + udm.size // 8)
            return idaapi.add_frame_member(pfn, name, offset, new_type)
        return idaapi.set_frame_member_type(pfn, offset, new_type)

    if udm is not None:
        idx = tif.find_udm(start, idaapi.STRMEM_OFFSET)
        if idx < 0:
            return False
        if collapsing:
            tif.del_udm(idx)
            return tif.add_udm(udm.name, new_type, start) == idaapi.TERR_OK
        return tif.set_udm_type(idx, new_type) == idaapi.TERR_OK

    new_udm = idaapi.udm_t()
    new_udm.name = "field_%X" % (start // 8)
    new_udm.type = new_type
    new_udm.offset = start
    new_udm.size = new_type.get_size() * 8
    return tif.add_udm(new_udm) == idaapi.TERR_OK


def make_udt_array_to_next(tr):
    pos = udt_position(tr)
    if pos is None:
        return False

    tif, start, elem, nitems, end, udm = pos
    wanted = (end - start) // (elem.get_size() * 8)
    if wanted < 1 or wanted == nitems:
        logger.info("No room for a larger array at offset %X", start // 8)
        return False
    return apply_udt_array(tif, start, elem, wanted, udm)


def resize_udt_array(tr, delta):
    pos = udt_position(tr)
    if pos is None:
        return False

    tif, start, elem, nitems, end, udm = pos
    room = (end - start) // (elem.get_size() * 8)
    wanted = max(1, nitems + delta)
    if wanted > room:
        logger.info("Clamped to %d items, next member is at offset %X", room, end // 8)
        wanted = room
    if wanted < 1 or wanted == nitems:
        return False
    return apply_udt_array(tif, start, elem, wanted, udm)


class resize_action_handler_t(idaapi.action_handler_t):
    def __init__(self, delta):
        idaapi.action_handler_t.__init__(self)
        self.delta = delta

    def update(self, ctx):
        return action_state(ctx)

    def activate(self, ctx):
        if ctx.widget_type in UDT_WIDGETS:
            ok = resize_udt_array(udt_type_ref(ctx), self.delta)
        else:
            ok = resize_array(ctx.cur_ea, self.delta)
        refresh_views()
        return ok


class to_next_action_handler_t(idaapi.action_handler_t):
    def update(self, ctx):
        return action_state(ctx)

    def activate(self, ctx):
        if ctx.widget_type in UDT_WIDGETS:
            ok = make_udt_array_to_next(udt_type_ref(ctx))
        else:
            # An explicit selection wins over the largest reasonable size.
            selected, start, end = idaapi.read_range_selection(ctx.widget)
            if selected:
                ok = make_array_to_next(start, end)
            else:
                ok = make_array_to_next(ctx.cur_ea)
        refresh_views()
        return ok


class popup_hooks_t(idaapi.UI_Hooks):
    def __init__(self, action_names):
        idaapi.UI_Hooks.__init__(self)
        self.action_names = action_names

    def finish_populating_widget_popup(self, widget, popup):
        if idaapi.get_widget_type(widget) not in (idaapi.BWN_DISASM,) + UDT_WIDGETS:
            return
        for name in self.action_names:
            idaapi.attach_action_to_popup(widget, popup, name, "Array/")


class ArrayHelper(idaapi.plugin_t):
    flags = idaapi.PLUGIN_FIX | idaapi.PLUGIN_HIDE
    comment = ""
    help = ""
    wanted_name = "array_helper"
    wanted_hotkey = ""

    actions: ClassVar[tuple[idaapi.action_desc_t, ...]] = (
        # Plain "8": on a Czech keyboard the layout consumes Shift to produce
        # the digit, so IDA sees the * of Shift+8 as an unmodified 8.
        idaapi.action_desc_t(
            "arrayhelper:tonext",
            "make array to next boundary",
            to_next_action_handler_t(),
            "8",
        ),
        idaapi.action_desc_t(
            "arrayhelper:incsize",
            "inc array cnt",
            resize_action_handler_t(+1),
            "Numpad+",
        ),
        idaapi.action_desc_t(
            "arrayhelper:decsize",
            "dec array cnt",
            resize_action_handler_t(-1),
            "Numpad-",
        ),
        idaapi.action_desc_t(
            "arrayhelper:incsize_10",
            "inc array cnt by 10",
            resize_action_handler_t(+10),
            "Shift-Numpad+",
        ),
        idaapi.action_desc_t(
            "arrayhelper:decsize_10",
            "dec array cnt by 10",
            resize_action_handler_t(-10),
            "shift-Numpad-",
        ),
    )

    def init(self):
        addon = idaapi.addon_info_t()
        addon.id = "milankovo.array_helper"
        addon.name = "Array Helper"
        addon.producer = "Milankovo"
        addon.url = "https://github.com/milankovo/array-helper"
        addon.version = "1.1.0"
        idaapi.register_addon(addon)
        for a in self.actions:
            idaapi.register_action(a)
        self.hooks = popup_hooks_t([a.name for a in self.actions])
        self.hooks.hook()
        return idaapi.PLUGIN_KEEP

    def term(self):
        self.hooks.unhook()
        for a in self.actions:
            idaapi.unregister_action(a.name)

    def run(self, arg):
        pass


def PLUGIN_ENTRY():
    return ArrayHelper()
