use crate::legislator::source_bind::FunctionFlavor;

use super::{
    is_ident_byte, is_ident_continue_char, is_line_or_block_comment, skip_regex_literal,
    skip_ws_and_comments,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BraceClose {
    Expression,
    Statement,
}

#[derive(Clone, Copy)]
struct BraceFrame {
    close: BraceClose,
    statements: bool,
    function: Option<FunctionFlavor>,
    method_container: bool,
}

#[derive(Clone, Copy)]
struct ConciseArrow {
    depth: SyntaxDepth,
    flavor: FunctionFlavor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SyntaxDepth {
    braces: usize,
    parens: usize,
    brackets: usize,
}

impl SyntaxDepth {
    fn is_within(self, outer: Self) -> bool {
        self.braces <= outer.braces
            && self.parens <= outer.parens
            && self.brackets <= outer.brackets
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlKind {
    For,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ForHead {
    brace_depth: usize,
    bracket_depth: usize,
    first_part: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingFunction {
    close: BraceClose,
    flavor: FunctionFlavor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParenKind {
    Function(PendingFunction),
    Control,
    For(ForHead),
    MaybeAsyncParams,
    Other,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AsyncReturnType {
    paren: usize,
    bracket: usize,
    angle: usize,
    brace: usize,
}

impl AsyncReturnType {
    fn at_type_depth(&self) -> bool {
        self.paren != 0 || self.bracket != 0 || self.angle != 0 || self.brace != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AsyncTokenState {
    None,
    Pending,
    BareParam,
    ArrowPossible,
    ReturnType(AsyncReturnType),
}

#[derive(Clone, Copy)]
struct UpdateOperator {
    byte: u8,
    postfix_capable: bool,
}

#[derive(Clone, Copy)]
struct FunctionTypeAnnotation {
    function: PendingFunction,
    paren: usize,
    bracket: usize,
    angle: usize,
    brace: usize,
    seen_atom: bool,
}

#[derive(Clone, Copy)]
struct ComputedMethodPrefix {
    flavor: FunctionFlavor,
    bracket_depth: usize,
    complete: bool,
}

impl FunctionTypeAnnotation {
    fn new(function: PendingFunction) -> Self {
        Self {
            function,
            paren: 0,
            bracket: 0,
            angle: 0,
            brace: 0,
            seen_atom: false,
        }
    }

    fn at_type_depth(&self) -> bool {
        self.paren != 0 || self.bracket != 0 || self.angle != 0 || self.brace != 0
    }
}

/// Heuristic token context used to distinguish regex literals from division.
/// Function, method, and arrow bodies carry the async/generator flavor proven
/// by their heads, so `await`/`yield` admit a following regex only in a
/// matching body. Outside those bodies they scan as identifiers, preserving
/// division after ordinary identifier uses; a direct `/` after `await` there
/// is recorded as module/script ambiguity for the caller to surface.
/// TypeScript return annotations are tracked for ordinary object, generic,
/// and union types; nested function-type arrows remain heuristic because
/// their `=>` is streamingly ambiguous with the outer arrow.
pub(crate) struct SlashScanContext {
    brace_frames: Vec<BraceFrame>,
    /// Index and flavor of each entry of `brace_frames` that is a function
    /// body, so the innermost one is found without walking the others.
    function_frames: Vec<(usize, FunctionFlavor)>,
    paren_kinds: Vec<ParenKind>,
    last_paren_close: Option<ParenKind>,
    ident: [u8; 16],
    ident_len: u8,
    ident_overflow: bool,
    prev_significant: Option<u8>,
    regex_allowed: bool,
    update_operator: Option<UpdateOperator>,
    trivia_since_significant: bool,
    prev_decl_keyword: bool,
    arrow_ahead: bool,
    arrow_flavor: FunctionFlavor,
    pending_concise_arrow: Option<(FunctionFlavor, SyntaxDepth)>,
    concise_arrows: Vec<ConciseArrow>,
    async_token: AsyncTokenState,
    after_dot: bool,
    dot_run: u8,
    expr_expected: bool,
    at_statement_start: bool,
    pending_control: Option<ControlKind>,
    pending_function: Option<PendingFunction>,
    pending_classes: Vec<(BraceClose, usize, usize)>,
    initial_function: Option<FunctionFlavor>,
    modifier_statement_start: Option<bool>,
    bracket_depth: usize,
    label_candidate: bool,
    case_label: Option<SyntaxDepth>,
    conditional_depths: Vec<SyntaxDepth>,
    conditional_before_dot: Option<SyntaxDepth>,
    function_type_annotation: Option<FunctionTypeAnnotation>,
    method_star_before_name: bool,
    method_generator_name: bool,
    computed_method_prefix: Option<ComputedMethodPrefix>,
    top_level_await_operand: bool,
    ambiguous_top_level_await_slash: bool,
    /// End of the last line on which a `/` in regex position was never
    /// closed; 0 when there was none.
    unclosed_regex_until: usize,
}

impl Default for SlashScanContext {
    fn default() -> Self {
        Self {
            brace_frames: Vec::new(),
            function_frames: Vec::new(),
            paren_kinds: Vec::new(),
            last_paren_close: None,
            ident: [0; 16],
            ident_len: 0,
            ident_overflow: false,
            prev_significant: None,
            regex_allowed: true,
            update_operator: None,
            trivia_since_significant: false,
            prev_decl_keyword: false,
            arrow_ahead: false,
            arrow_flavor: FunctionFlavor::NORMAL,
            pending_concise_arrow: None,
            concise_arrows: Vec::new(),
            async_token: AsyncTokenState::None,
            after_dot: false,
            dot_run: 0,
            expr_expected: true,
            at_statement_start: false,
            pending_control: None,
            pending_function: None,
            pending_classes: Vec::new(),
            initial_function: None,
            modifier_statement_start: None,
            bracket_depth: 0,
            label_candidate: false,
            case_label: None,
            conditional_depths: Vec::new(),
            conditional_before_dot: None,
            function_type_annotation: None,
            method_star_before_name: false,
            method_generator_name: false,
            computed_method_prefix: None,
            top_level_await_operand: false,
            ambiguous_top_level_await_slash: false,
            unclosed_regex_until: 0,
        }
    }
}

impl SlashScanContext {
    pub(crate) fn statement() -> Self {
        Self {
            at_statement_start: true,
            ..Self::default()
        }
    }

    pub(crate) fn statement_with_initial_function(initial_function: FunctionFlavor) -> Self {
        Self {
            initial_function: Some(initial_function),
            ..Self::statement()
        }
    }

    pub(crate) fn expression_with_initial_function(initial_function: FunctionFlavor) -> Self {
        Self {
            initial_function: Some(initial_function),
            ..Self::default()
        }
    }

    pub(crate) fn saw_ambiguous_top_level_await_slash(&self) -> bool {
        self.ambiguous_top_level_await_slash
    }

    /// The scan met a `/` that is neither a complete regex literal nor in
    /// division position, so what it took for code or text may be wrong.
    pub(crate) fn saw_unclosed_regex(&self) -> bool {
        self.unclosed_regex_until > 0
    }

    pub(crate) fn in_statement_position(&self) -> bool {
        self.modifier_statement_start
            .unwrap_or(self.at_statement_start)
    }

    fn ident_is(&self, want: &[u8]) -> bool {
        !self.ident_overflow
            && self.ident_len as usize == want.len()
            && self.ident[..self.ident_len as usize] == *want
    }

    fn clear_ident(&mut self) {
        self.ident_len = 0;
        self.ident_overflow = false;
    }

    fn clear_member_access(&mut self) {
        self.after_dot = false;
        self.dot_run = 0;
    }

    fn push_ident_byte(&mut self, b: u8) {
        if self.ident_len == 0 {
            self.method_generator_name = false;
        }
        if self.ident_len as usize >= self.ident.len() {
            self.ident_overflow = true;
            return;
        }
        self.ident[self.ident_len as usize] = b;
        self.ident_len += 1;
    }

    fn syntax_depth(&self) -> SyntaxDepth {
        SyntaxDepth {
            braces: self.brace_frames.len(),
            parens: self.paren_kinds.len(),
            brackets: self.bracket_depth,
        }
    }

    fn in_statement_body(&self) -> bool {
        self.brace_frames
            .last()
            .is_none_or(|frame| frame.statements)
    }

    fn in_method_container(&self) -> bool {
        self.brace_frames
            .last()
            .is_some_and(|frame| frame.method_container)
    }

    fn clear_complete_computed_method_prefix(&mut self) {
        if self
            .computed_method_prefix
            .is_some_and(|prefix| prefix.complete)
        {
            self.computed_method_prefix = None;
        }
    }

    pub(super) fn current_function_flavor(&self) -> Option<FunctionFlavor> {
        let innermost = self.function_frames.last().copied();
        if let Some(concise) = self.concise_arrows.last() {
            return match innermost {
                Some((index, flavor)) if index >= concise.depth.braces => Some(flavor),
                _ => Some(concise.flavor),
            };
        }
        innermost
            .map(|(_, flavor)| flavor)
            .or(self.initial_function)
    }

    fn activate_pending_concise_arrow(&mut self) {
        if let Some((flavor, depth)) = self.pending_concise_arrow.take() {
            self.concise_arrows.push(ConciseArrow { depth, flavor });
        }
    }

    fn end_concise_arrows_at_current_depth(&mut self) {
        let depth = self.syntax_depth();
        while self
            .concise_arrows
            .last()
            .is_some_and(|arrow| depth.is_within(arrow.depth))
        {
            self.concise_arrows.pop();
        }
    }

    fn clear_async_token_unless_return_type(&mut self) {
        if !matches!(self.async_token, AsyncTokenState::ReturnType(_)) {
            self.async_token = AsyncTokenState::None;
        }
    }

    fn note_async_return_type_byte(&mut self, b: u8) {
        let AsyncTokenState::ReturnType(mut annotation) = self.async_token else {
            return;
        };
        if b.is_ascii_whitespace() {
            return;
        }
        if !annotation.at_type_depth() && matches!(b, b';' | b',') {
            self.async_token = AsyncTokenState::None;
            return;
        }
        match b {
            b'(' => annotation.paren += 1,
            b')' => annotation.paren = annotation.paren.saturating_sub(1),
            b'[' => annotation.bracket += 1,
            b']' => annotation.bracket = annotation.bracket.saturating_sub(1),
            b'<' => annotation.angle += 1,
            b'>' => annotation.angle = annotation.angle.saturating_sub(1),
            _ => {}
        }
        self.async_token = AsyncTokenState::ReturnType(annotation);
    }

    fn note_async_return_type_brace_open(&mut self) {
        if let AsyncTokenState::ReturnType(mut annotation) = self.async_token {
            annotation.brace += 1;
            self.async_token = AsyncTokenState::ReturnType(annotation);
        }
    }

    fn note_async_return_type_brace_close(&mut self) {
        if let AsyncTokenState::ReturnType(mut annotation) = self.async_token {
            annotation.brace = annotation.brace.saturating_sub(1);
            self.async_token = AsyncTokenState::ReturnType(annotation);
        }
    }

    fn in_for_head_first_part(&self) -> bool {
        matches!(
            self.paren_kinds.last(),
            Some(ParenKind::For(head))
                if head.first_part
                    && head.brace_depth == self.brace_frames.len()
                    && head.bracket_depth == self.bracket_depth
        )
    }

    fn note_for_head_semicolon(&mut self) {
        let brace_depth = self.brace_frames.len();
        let bracket_depth = self.bracket_depth;
        if let Some(ParenKind::For(head)) = self.paren_kinds.last_mut()
            && head.brace_depth == brace_depth
            && head.bracket_depth == bracket_depth
        {
            head.first_part = false;
        }
    }

    fn prune_nested_depths(&mut self) {
        let depth = self.syntax_depth();
        while self
            .conditional_depths
            .last()
            .is_some_and(|pending| !pending.is_within(depth))
        {
            self.conditional_depths.pop();
        }
        if self
            .case_label
            .is_some_and(|pending| !pending.is_within(depth))
        {
            self.case_label = None;
        }
    }

    fn take_conditional_at_current_depth(&mut self) -> Option<SyntaxDepth> {
        if self.conditional_depths.last().copied() == Some(self.syntax_depth()) {
            self.conditional_depths.pop()
        } else {
            None
        }
    }

    fn note_type_annotation_byte(&mut self, b: u8) {
        let Some(mut annotation) = self.function_type_annotation else {
            return;
        };
        if b.is_ascii_whitespace() {
            return;
        }
        if !annotation.at_type_depth() && matches!(b, b';' | b',') {
            self.function_type_annotation = None;
            return;
        }
        match b {
            b'(' => annotation.paren += 1,
            b')' => {
                annotation.paren = annotation.paren.saturating_sub(1);
                annotation.seen_atom = true;
            }
            b'[' => annotation.bracket += 1,
            b']' => {
                annotation.bracket = annotation.bracket.saturating_sub(1);
                annotation.seen_atom = true;
            }
            b'<' => annotation.angle += 1,
            b'>' if self.prev_significant == Some(b'=') => annotation.seen_atom = false,
            b'>' => {
                annotation.angle = annotation.angle.saturating_sub(1);
                annotation.seen_atom = true;
            }
            b'|' | b'&' | b'?' | b':' => annotation.seen_atom = false,
            _ => annotation.seen_atom = true,
        }
        self.function_type_annotation = Some(annotation);
    }

    fn note_type_annotation_atom(&mut self) {
        if let Some(mut annotation) = self.function_type_annotation {
            annotation.seen_atom = true;
            self.function_type_annotation = Some(annotation);
        }
    }

    fn finish_ident(&mut self) {
        if self.ident_len == 0 && !self.ident_overflow {
            return;
        }
        let method_star_before_name = self.method_star_before_name;
        self.method_star_before_name = false;
        let is_function = self.ident_is(b"function");
        let is_class = self.ident_is(b"class");
        let is_case = self.ident_is(b"case");
        let is_default = self.ident_is(b"default");
        let is_for = self.ident_is(b"for");
        let is_async = self.ident_is(b"async");
        let is_await = self.ident_is(b"await");
        let is_yield = self.ident_is(b"yield");
        let is_of = self.ident_is(b"of");
        let is_decl_keyword =
            self.ident_is(b"const") || self.ident_is(b"let") || self.ident_is(b"var");
        let is_modifier = is_async || self.ident_is(b"export") || is_default;
        let is_control = is_for
            || self.ident_is(b"if")
            || self.ident_is(b"while")
            || self.ident_is(b"switch")
            || self.ident_is(b"with")
            || self.ident_is(b"catch");
        let is_statement_start_keyword = self.ident_is(b"else") || self.ident_is(b"do");
        let is_expr_keyword = self.ident_is(b"return")
            || self.ident_is(b"throw")
            || self.ident_is(b"case")
            || self.ident_is(b"new")
            || self.ident_is(b"typeof")
            || self.ident_is(b"void")
            || self.ident_is(b"delete")
            || self.ident_is(b"in")
            || self.ident_is(b"instanceof")
            || self.ident_is(b"extends");
        let statement_start = self.at_statement_start;
        let after_dot = self.after_dot;
        let async_pending = self.async_token == AsyncTokenState::Pending;
        let numeric_start = self.ident.first().is_some_and(|b| b.is_ascii_digit());
        let function_flavor = self.current_function_flavor();
        let await_in_for_head = is_await && self.pending_control == Some(ControlKind::For);
        let await_operator = is_await
            && !await_in_for_head
            && function_flavor.is_some_and(FunctionFlavor::permits_await);
        let yield_operator = is_yield && function_flavor.is_some_and(FunctionFlavor::permits_yield);
        let of_operator = is_of
            && self.in_for_head_first_part()
            && !self.regex_allowed
            && !self.prev_decl_keyword;
        let top_level_await_operand =
            is_await && !after_dot && !await_in_for_head && function_flavor.is_none();
        self.top_level_await_operand = top_level_await_operand;
        self.clear_ident();
        self.clear_member_access();
        self.update_operator = None;
        self.prev_significant = Some(0);
        self.prev_decl_keyword = is_decl_keyword && !after_dot;
        self.arrow_ahead = false;
        self.clear_async_token_unless_return_type();

        if after_dot {
            if method_star_before_name {
                self.method_generator_name = true;
            }
            if async_pending {
                self.async_token = AsyncTokenState::BareParam;
            }
            self.label_candidate = false;
            self.expr_expected = false;
            self.at_statement_start = false;
            self.modifier_statement_start = None;
            self.pending_control = None;
            self.regex_allowed = false;
            return;
        }
        if is_function || is_class {
            let statement = self.in_statement_position();
            let close = if statement {
                BraceClose::Statement
            } else {
                BraceClose::Expression
            };
            if is_function {
                self.pending_function = Some(PendingFunction {
                    close,
                    flavor: if async_pending {
                        FunctionFlavor::ASYNC
                    } else {
                        FunctionFlavor::NORMAL
                    },
                });
            } else {
                self.pending_classes
                    .push((close, self.brace_frames.len(), self.paren_kinds.len()));
            }
            self.label_candidate = false;
            self.expr_expected = false;
            self.at_statement_start = false;
            self.modifier_statement_start = None;
            self.pending_control = None;
            self.regex_allowed = false;
            return;
        }
        if is_modifier {
            if is_async {
                self.async_token = AsyncTokenState::Pending;
            }
            if is_default && self.modifier_statement_start.is_none() && self.in_statement_body() {
                self.case_label = Some(self.syntax_depth());
            }
            if self.modifier_statement_start.is_none() {
                self.modifier_statement_start = Some(self.at_statement_start);
            }
            self.label_candidate = false;
            self.expr_expected = true;
            self.regex_allowed = false;
            return;
        }
        self.modifier_statement_start = None;
        if is_control {
            self.pending_control = Some(if is_for {
                ControlKind::For
            } else {
                ControlKind::Other
            });
            self.label_candidate = false;
            self.expr_expected = false;
            self.at_statement_start = false;
            self.regex_allowed = false;
            return;
        }
        if !await_in_for_head {
            self.pending_control = None;
        }
        if of_operator {
            self.label_candidate = false;
            self.expr_expected = true;
            self.at_statement_start = false;
            self.regex_allowed = true;
            return;
        }
        if is_statement_start_keyword {
            self.label_candidate = false;
            self.expr_expected = true;
            self.at_statement_start = true;
            self.regex_allowed = true;
            return;
        }
        if is_expr_keyword || await_operator || yield_operator {
            if is_case && self.in_statement_body() {
                self.case_label = Some(self.syntax_depth());
            }
            self.label_candidate = false;
            self.expr_expected = true;
            self.at_statement_start = false;
            self.regex_allowed = true;
            return;
        }
        if async_pending && !numeric_start {
            self.async_token = AsyncTokenState::BareParam;
        }
        self.method_generator_name = method_star_before_name;
        self.label_candidate = statement_start;
        self.expr_expected = false;
        self.at_statement_start = false;
        self.regex_allowed = false;
    }

    pub(crate) fn note_brace_open(&mut self) {
        self.finish_ident();
        self.top_level_await_operand = false;
        self.method_star_before_name = false;
        self.method_generator_name = false;
        self.clear_complete_computed_method_prefix();
        self.clear_member_access();
        self.label_candidate = false;
        self.note_async_return_type_brace_open();
        let depth = self.brace_frames.len();
        let paren_close = self.last_paren_close.take();
        let mut pending_function = match paren_close {
            Some(ParenKind::Function(function)) => Some(function),
            _ => None,
        };
        let mut type_annotation_open = false;
        if let Some(mut annotation) = self.function_type_annotation {
            if !annotation.at_type_depth() && annotation.seen_atom {
                pending_function = Some(annotation.function);
                self.function_type_annotation = None;
            } else {
                annotation.brace += 1;
                self.function_type_annotation = Some(annotation);
                type_annotation_open = true;
            }
        }
        let class_close =
            self.pending_classes
                .last()
                .copied()
                .and_then(|(close, brace_depth, paren_depth)| {
                    (brace_depth == depth
                        && paren_depth == self.paren_kinds.len()
                        && !self.expr_expected)
                        .then_some(close)
                });
        if class_close.is_some() {
            self.pending_classes.pop();
        }
        let frame = if type_annotation_open {
            BraceFrame {
                close: BraceClose::Expression,
                statements: false,
                function: None,
                method_container: false,
            }
        } else if let Some(close) = class_close {
            BraceFrame {
                close,
                statements: true,
                function: Some(FunctionFlavor::NORMAL),
                method_container: true,
            }
        } else if let Some(function) = pending_function {
            BraceFrame {
                close: function.close,
                statements: true,
                function: Some(function.flavor),
                method_container: false,
            }
        } else if self.arrow_ahead {
            BraceFrame {
                close: BraceClose::Statement,
                statements: true,
                function: Some(self.arrow_flavor),
                method_container: false,
            }
        } else if matches!(paren_close, Some(ParenKind::Control | ParenKind::For(_)))
            || self.at_statement_start
        {
            BraceFrame {
                close: BraceClose::Statement,
                statements: true,
                function: None,
                method_container: false,
            }
        } else if self.expr_expected || self.prev_decl_keyword {
            BraceFrame {
                close: BraceClose::Expression,
                statements: false,
                function: None,
                method_container: self.expr_expected,
            }
        } else {
            BraceFrame {
                close: BraceClose::Statement,
                statements: true,
                function: None,
                method_container: false,
            }
        };
        if let Some(flavor) = frame.function {
            self.function_frames.push((self.brace_frames.len(), flavor));
        }
        self.brace_frames.push(frame);
        self.arrow_ahead = false;
        self.arrow_flavor = FunctionFlavor::NORMAL;
        self.pending_concise_arrow = None;
        self.clear_async_token_unless_return_type();
        self.pending_control = None;
        self.modifier_statement_start = None;
        self.update_operator = None;
        self.prev_decl_keyword = false;
        self.expr_expected = true;
        self.at_statement_start = frame.statements;
        self.regex_allowed = true;
        self.prev_significant = Some(b'{');
        self.trivia_since_significant = false;
    }

    pub(crate) fn note_brace_close(&mut self) {
        self.finish_ident();
        self.top_level_await_operand = false;
        self.method_star_before_name = false;
        self.method_generator_name = false;
        self.clear_complete_computed_method_prefix();
        self.clear_member_access();
        self.label_candidate = false;
        self.note_async_return_type_brace_close();
        self.end_concise_arrows_at_current_depth();
        if let Some(mut annotation) = self.function_type_annotation
            && annotation.brace != 0
        {
            annotation.brace -= 1;
            annotation.seen_atom = true;
            self.function_type_annotation = Some(annotation);
        }
        if let Some(frame) = self.brace_frames.pop() {
            self.function_frames
                .pop_if(|(index, _)| *index == self.brace_frames.len());
            let expression = frame.close == BraceClose::Expression;
            self.expr_expected = !expression;
            self.at_statement_start = !expression;
            self.regex_allowed = !expression;
        } else {
            self.expr_expected = false;
            self.at_statement_start = false;
            self.regex_allowed = false;
        }
        self.last_paren_close = None;
        self.arrow_ahead = false;
        self.arrow_flavor = FunctionFlavor::NORMAL;
        self.clear_async_token_unless_return_type();
        self.pending_control = None;
        self.update_operator = None;
        self.prev_decl_keyword = false;
        self.prune_nested_depths();
        self.prev_significant = Some(b'}');
        self.trivia_since_significant = false;
    }

    pub(crate) fn note_char(&mut self, c: char) {
        if c.is_ascii() {
            self.note_byte(c as u8);
            return;
        }
        if is_ident_continue_char(c) {
            self.activate_pending_concise_arrow();
            self.note_type_annotation_atom();
            let mut encoded = [0; 4];
            for &b in c.encode_utf8(&mut encoded).as_bytes() {
                self.push_ident_byte(b);
            }
        } else if c.is_whitespace() {
            self.finish_ident();
            self.trivia_since_significant = true;
        } else {
            self.note_inert();
        }
    }

    pub(crate) fn note_byte(&mut self, b: u8) {
        if let Some(depth) = self.conditional_before_dot.take()
            && b.is_ascii_digit()
        {
            self.conditional_depths.push(depth);
        }
        self.note_async_return_type_byte(b);
        self.note_type_annotation_byte(b);
        if is_ident_byte(b) {
            self.activate_pending_concise_arrow();
            self.push_ident_byte(b);
            return;
        }
        self.finish_ident();
        if b.is_ascii_whitespace() {
            self.trivia_since_significant = true;
            return;
        }
        if b != b'/' {
            self.top_level_await_operand = false;
        }
        let method_star_before_token = self.method_star_before_name;
        if b != b'#' || !self.in_method_container() {
            self.method_star_before_name = false;
        }
        let method_generator_name = std::mem::take(&mut self.method_generator_name);
        if b != b'{' {
            self.activate_pending_concise_arrow();
        }
        if matches!(b, b',' | b';' | b')' | b']') {
            self.end_concise_arrows_at_current_depth();
        }
        self.prev_decl_keyword = false;
        let continues_dot_run =
            b == b'.' && self.prev_significant == Some(b'.') && !self.trivia_since_significant;
        if !matches!(b, b'.' | b'#') {
            self.clear_member_access();
        }
        let paren_close_before = self.last_paren_close.take();
        let prior_update = self.update_operator.take();
        let repeated_update = prior_update.is_some_and(|op| op.byte == b)
            && self.prev_significant == Some(b)
            && !self.trivia_since_significant;
        let postfix_capable = !self.regex_allowed;
        if b != b':' {
            self.label_candidate = false;
        }
        let was_equals = self.prev_significant == Some(b'=');
        let was_question = self.prev_significant == Some(b'?');
        let async_pending = self.async_token == AsyncTokenState::Pending;
        let computed_method = if b == b'(' {
            match self.computed_method_prefix {
                Some(prefix) if prefix.complete => {
                    self.computed_method_prefix = None;
                    Some(PendingFunction {
                        close: BraceClose::Expression,
                        flavor: prefix.flavor,
                    })
                }
                _ => None,
            }
        } else {
            self.clear_complete_computed_method_prefix();
            None
        };
        let method_function = if let Some(function) = computed_method {
            Some(function)
        } else if b == b'('
            && self.prev_significant == Some(0)
            && self.in_method_container()
            && self.async_token != AsyncTokenState::Pending
        {
            let mut flavor = if self.async_token == AsyncTokenState::BareParam {
                FunctionFlavor::ASYNC
            } else {
                FunctionFlavor::NORMAL
            };
            if method_generator_name {
                flavor = flavor.with_generator();
            }
            Some(PendingFunction {
                close: BraceClose::Expression,
                flavor,
            })
        } else {
            None
        };
        self.arrow_ahead = false;
        if b == b'*' {
            if let Some(mut function) = self.pending_function {
                function.flavor = function.flavor.with_generator();
                self.pending_function = Some(function);
            } else if self.in_method_container() {
                self.method_star_before_name = true;
            }
        }
        if b != b'(' {
            self.pending_control = None;
        }
        let preserve_async_method_prefix = (b == b'*' && self.method_star_before_name)
            || (b == b'#' && async_pending && self.in_method_container());
        match b {
            b'(' => {
                let kind = if let Some(function) = self.pending_function.take() {
                    ParenKind::Function(function)
                } else if let Some(control) = self.pending_control {
                    match control {
                        ControlKind::For => ParenKind::For(ForHead {
                            brace_depth: self.brace_frames.len(),
                            bracket_depth: self.bracket_depth,
                            first_part: true,
                        }),
                        ControlKind::Other => ParenKind::Control,
                    }
                } else if let Some(function) = method_function {
                    ParenKind::Function(function)
                } else if async_pending {
                    ParenKind::MaybeAsyncParams
                } else {
                    ParenKind::Other
                };
                self.paren_kinds.push(kind);
                self.pending_control = None;
                self.modifier_statement_start = None;
                self.expr_expected = true;
                self.at_statement_start = false;
                self.regex_allowed = true;
            }
            b')' => {
                self.last_paren_close = Some(self.paren_kinds.pop().unwrap_or(ParenKind::Other));
                self.prune_nested_depths();
                self.expr_expected = false;
                self.at_statement_start = false;
                self.regex_allowed = false;
            }
            b'[' => {
                self.bracket_depth += 1;
                if self.in_method_container() && self.computed_method_prefix.is_none() {
                    let mut flavor = if async_pending {
                        FunctionFlavor::ASYNC
                    } else {
                        FunctionFlavor::NORMAL
                    };
                    if method_star_before_token {
                        flavor = flavor.with_generator();
                    }
                    self.computed_method_prefix = Some(ComputedMethodPrefix {
                        flavor,
                        bracket_depth: self.bracket_depth,
                        complete: false,
                    });
                }
                self.expr_expected = true;
                self.at_statement_start = false;
                self.regex_allowed = true;
            }
            b']' => {
                let bracket_before = self.bracket_depth;
                self.bracket_depth = self.bracket_depth.saturating_sub(1);
                if let Some(prefix) = self.computed_method_prefix.as_mut()
                    && bracket_before == prefix.bracket_depth
                {
                    prefix.complete = true;
                }
                self.prune_nested_depths();
                self.expr_expected = false;
                self.at_statement_start = false;
                self.regex_allowed = false;
            }
            b';' => {
                self.note_for_head_semicolon();
                self.expr_expected = true;
                self.at_statement_start = true;
                self.pending_function = None;
                self.pending_classes.clear();
                self.modifier_statement_start = None;
                self.regex_allowed = true;
            }
            b'.' | b'#' => {
                if b == b'.' && was_question {
                    self.conditional_before_dot = self.take_conditional_at_current_depth();
                }
                let spread = if b == b'.' {
                    self.dot_run = if continues_dot_run {
                        self.dot_run.saturating_add(1)
                    } else {
                        1
                    };
                    self.dot_run >= 3
                } else {
                    self.dot_run = 0;
                    false
                };
                self.after_dot = !spread;
                self.expr_expected = true;
                self.at_statement_start = false;
                self.regex_allowed = spread;
            }
            b':' => {
                self.pending_function = None;
                if let Some(ParenKind::Function(function)) = paren_close_before {
                    self.function_type_annotation = Some(FunctionTypeAnnotation::new(function));
                }
                if matches!(paren_close_before, Some(ParenKind::MaybeAsyncParams)) {
                    self.async_token = AsyncTokenState::ReturnType(AsyncReturnType::default());
                }
                if self.pending_classes.last().copied().is_some_and(
                    |(_, brace_depth, paren_depth)| {
                        brace_depth == self.brace_frames.len()
                            && paren_depth == self.paren_kinds.len()
                    },
                ) {
                    self.pending_classes.pop();
                }
                let conditional = self.take_conditional_at_current_depth().is_some();
                let case_label = self.case_label == Some(self.syntax_depth());
                if !conditional && case_label {
                    self.case_label = None;
                }
                self.at_statement_start = !conditional && (case_label || self.label_candidate);
                self.label_candidate = false;
                self.expr_expected = true;
                self.regex_allowed = true;
            }
            b',' | b'=' | b'!' | b'&' | b'|' | b'?' | b'+' | b'-' | b'*' | b'%' | b'~' | b'^'
            | b'<' | b'>' => {
                if b == b'?' {
                    if was_question {
                        let _ = self.take_conditional_at_current_depth();
                    } else {
                        self.conditional_depths.push(self.syntax_depth());
                    }
                }
                if b == b'=' {
                    let in_return_type = matches!(self.async_token, AsyncTokenState::ReturnType(_));
                    let return_type_complete = matches!(
                        self.async_token,
                        AsyncTokenState::ReturnType(annotation) if !annotation.at_type_depth()
                    );
                    let async_arrow_possible = self.async_token == AsyncTokenState::BareParam
                        || matches!(paren_close_before, Some(ParenKind::MaybeAsyncParams))
                        || return_type_complete;
                    self.async_token = if async_arrow_possible {
                        AsyncTokenState::ArrowPossible
                    } else if in_return_type {
                        self.async_token
                    } else {
                        AsyncTokenState::None
                    };
                }
                if b == b'>' {
                    let async_arrow =
                        was_equals && self.async_token == AsyncTokenState::ArrowPossible;
                    if was_equals {
                        self.arrow_ahead = true;
                        self.arrow_flavor = if async_arrow {
                            FunctionFlavor::ASYNC
                        } else {
                            FunctionFlavor::NORMAL
                        };
                        self.pending_concise_arrow = Some((self.arrow_flavor, self.syntax_depth()));
                    }
                    if was_equals || !matches!(self.async_token, AsyncTokenState::ReturnType(_)) {
                        self.async_token = AsyncTokenState::None;
                    }
                } else if b != b'=' && !preserve_async_method_prefix {
                    self.clear_async_token_unless_return_type();
                }
                self.expr_expected = true;
                self.at_statement_start = false;
                if repeated_update {
                    if let Some(op) = prior_update {
                        self.regex_allowed = !op.postfix_capable;
                    }
                } else {
                    if matches!(b, b'+' | b'-') {
                        self.update_operator = Some(UpdateOperator {
                            byte: b,
                            postfix_capable,
                        });
                    }
                    // TS postfix non-null assertion: `n!` after an
                    // expression atom continues the expression, so a
                    // following `/` is division — the same postfix rule
                    // as `count++`. `postfix_capable` is exactly "an
                    // atom precedes" (regex was not allowed before this
                    // byte); in prefix position `!` is logical-not and
                    // a regex may follow it. A control-flow head is the
                    // exception: `if (x) !/re/` starts an expression
                    // statement, so after a control close paren `!`
                    // stays a prefix operator.
                    let postfix_nonnull = b == b'!'
                        && postfix_capable
                        && !matches!(
                            paren_close_before,
                            Some(ParenKind::Control | ParenKind::For(_))
                        );
                    self.regex_allowed = !postfix_nonnull;
                }
            }
            _ => {
                self.expr_expected = b.is_ascii();
                self.at_statement_start = false;
                self.regex_allowed = b.is_ascii();
            }
        }
        if b != b'=' && !preserve_async_method_prefix {
            self.clear_async_token_unless_return_type();
        }
        self.prev_significant = Some(b);
        self.trivia_since_significant = false;
    }

    pub(crate) fn note_trivia(&mut self) {
        self.finish_ident();
        self.trivia_since_significant = true;
    }

    pub(crate) fn note_template_interpolation_open(&mut self) {
        self.finish_ident();
        self.top_level_await_operand = false;
        self.method_star_before_name = false;
        self.method_generator_name = false;
        self.clear_complete_computed_method_prefix();
        self.clear_member_access();
        self.label_candidate = false;
        self.last_paren_close = None;
        self.arrow_ahead = false;
        self.pending_control = None;
        self.update_operator = None;
        self.prev_decl_keyword = false;
        self.brace_frames.push(BraceFrame {
            close: BraceClose::Expression,
            statements: false,
            function: None,
            method_container: false,
        });
        self.clear_async_token_unless_return_type();
        self.expr_expected = true;
        self.at_statement_start = false;
        self.regex_allowed = true;
        self.prev_significant = Some(b'{');
        self.trivia_since_significant = false;
    }

    pub(crate) fn note_statement_construct(&mut self) {
        self.finish_ident();
        self.top_level_await_operand = false;
        self.method_star_before_name = false;
        self.method_generator_name = false;
        self.clear_complete_computed_method_prefix();
        self.clear_member_access();
        self.label_candidate = false;
        self.last_paren_close = None;
        self.arrow_ahead = false;
        self.pending_control = None;
        self.update_operator = None;
        self.prev_decl_keyword = false;
        self.async_token = AsyncTokenState::None;
        self.expr_expected = true;
        self.at_statement_start = true;
        self.regex_allowed = true;
        self.prev_significant = Some(b'}');
        self.trivia_since_significant = false;
    }

    pub(crate) fn note_inert(&mut self) {
        self.activate_pending_concise_arrow();
        self.finish_ident();
        self.clear_complete_computed_method_prefix();
        self.top_level_await_operand = false;
        if self.method_star_before_name {
            self.method_star_before_name = false;
            self.method_generator_name = true;
        }
        self.clear_member_access();
        self.note_type_annotation_atom();
        self.label_candidate = false;
        self.last_paren_close = None;
        self.arrow_ahead = false;
        self.pending_control = None;
        self.update_operator = None;
        self.prev_decl_keyword = false;
        if self.async_token == AsyncTokenState::Pending && self.in_method_container() {
            self.async_token = AsyncTokenState::BareParam;
        } else {
            self.clear_async_token_unless_return_type();
        }
        self.expr_expected = false;
        self.at_statement_start = false;
        self.regex_allowed = false;
        self.prev_significant = Some(0);
        self.trivia_since_significant = false;
    }

    pub(crate) fn skip_regex_or_slash(&mut self, source: &str, i: usize) -> usize {
        self.finish_ident();
        if is_line_or_block_comment(source, i) {
            self.trivia_since_significant = true;
            return skip_ws_and_comments(source, i);
        }
        self.activate_pending_concise_arrow();
        if self.top_level_await_operand {
            self.ambiguous_top_level_await_slash = true;
            self.top_level_await_operand = false;
        }
        self.method_star_before_name = false;
        self.method_generator_name = false;
        self.clear_complete_computed_method_prefix();
        self.clear_member_access();
        self.label_candidate = false;
        let mut regex_end = None;
        if self.regex_allowed && i >= self.unclosed_regex_until {
            match skip_regex_literal(source, i) {
                Ok(end) => regex_end = Some(end),
                // Nothing closes it, so read a division: that keeps the code
                // after it visible. Later slashes on the line are not tried
                // again, which would rescan the line once per slash.
                Err(line_end) => self.unclosed_regex_until = line_end,
            }
        }
        self.last_paren_close = None;
        self.arrow_ahead = false;
        self.pending_control = None;
        self.update_operator = None;
        self.prev_decl_keyword = false;
        self.async_token = AsyncTokenState::None;
        if let Some(end) = regex_end {
            self.expr_expected = false;
            self.at_statement_start = false;
            self.regex_allowed = false;
            self.prev_significant = Some(0);
            self.trivia_since_significant = false;
            end
        } else {
            self.expr_expected = true;
            self.at_statement_start = false;
            self.regex_allowed = true;
            self.prev_significant = Some(b'/');
            self.trivia_since_significant = false;
            i + 1
        }
    }
}
