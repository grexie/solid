//! Idiomatic TypeScript WHATWG Fetch API (`fetch`, `Request`, `Response`, `Headers`,
//! `URLSearchParams`, `FormData`, `ReadableStream` / `getReader`), Inbound HTTP streaming,
//! RFC-8259 `JsonValue` (`JSON.parse` / `req.json()` / `res.json()`), and Inbound/Outbound
//! `WebSocket` lowering for Solid's AOT TypeScript compiler.

use super::{property_key_name, TsChecker};
use crate::error::CompilerResult;
use crate::ir::*;
use crate::types::{IrType, LiteralType, ObjectField, ObjectType};
use oxc_ast::ast::*;

/// Resolves ambient built-in HTTP / Fetch / Streaming / WebSocket / JSON / Form type names.
pub(super) fn resolve_builtin_net_type(name: &str) -> Option<IrType> {
    match name {
        "HttpRequest" | "Request" => Some(IrType::solid_brand("HttpRequest")),
        "HttpResponse" | "Response" | "FetchResponse" => Some(IrType::solid_brand("HttpResponse")),
        "Headers" | "HttpHeaders" => Some(IrType::solid_brand("HttpHeadersBuf")),
        "ResponseHeaders" => Some(IrType::solid_brand("HttpRespHeaders")),
        "QueryParams" => Some(IrType::solid_brand("HttpQuery")),
        "URLSearchParams" | "FormData" | "FormParams" => Some(IrType::solid_brand("HttpForm")),
        "ReadableStream" => Some(IrType::solid_brand("HttpReqStream")),
        "ReadableStreamDefaultReader" => Some(IrType::solid_brand("HttpReqReader")),
        "JsonValue" => Some(IrType::solid_brand("JsonValue")),
        "WebSocket" => Some(IrType::solid_brand("WebSocket")),
        "RequestInit" | "ResponseInit" => Some(IrType::Object(ObjectType::empty())),
        _ => None,
    }
}

fn str_lit(s: &str) -> IrExpr {
    IrExpr::new(IrType::String, IrExprKind::String(s.to_string()))
}

fn ensure_str(e: IrExpr) -> IrExpr {
    if e.ty.is_string_like() {
        e
    } else {
        IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(e)))
    }
}

fn outgoing_request_type() -> IrType {
    IrType::Object(ObjectType::from_fields([
        ObjectField {
            name: "__solid_brand".into(),
            ty: IrType::Literal(LiteralType::String("OutgoingRequest".into())),
            optional: false,
            readonly: true,
        },
        ObjectField {
            name: "body".into(),
            ty: IrType::String,
            optional: false,
            readonly: false,
        },
        ObjectField {
            name: "headers".into(),
            ty: IrType::String,
            optional: false,
            readonly: false,
        },
        ObjectField {
            name: "method".into(),
            ty: IrType::String,
            optional: false,
            readonly: false,
        },
        ObjectField {
            name: "url".into(),
            ty: IrType::String,
            optional: false,
            readonly: false,
        },
    ]))
}

struct FetchInitParts {
    method: Option<IrExpr>,
    status: Option<IrExpr>,
    headers_pairs: Vec<(IrExpr, IrExpr)>,
    headers_raw: Option<IrExpr>,
    body: Option<IrExpr>,
    body_is_form: bool,
}

impl<'a> TsChecker<'a> {
    fn alloc_net_temp(&mut self, prefix: &str, ty: IrType) -> u32 {
        if let Some(frame) = self.fn_stack.last_mut() {
            frame.alloc_local(prefix, ty)
        } else {
            let idx = self.init_temp_counter;
            self.init_temp_counter += 1;
            idx
        }
    }

    fn extract_fetch_init(&mut self, expr: &'a Expression<'a>) -> CompilerResult<FetchInitParts> {
        let mut parts = FetchInitParts {
            method: None,
            status: None,
            headers_pairs: Vec::new(),
            headers_raw: None,
            body: None,
            body_is_form: false,
        };
        if let Expression::ObjectExpression(obj) = expr {
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    let Some(k) = property_key_name(&p.key) else {
                        continue;
                    };
                    match k.as_str() {
                        "method" => {
                            let v = self.lower_expr(&p.value, Some(&IrType::String))?;
                            parts.method = Some(ensure_str(v));
                        }
                        "status" => {
                            let v = self.lower_expr(&p.value, Some(&IrType::Number))?;
                            parts.status = Some(v);
                        }
                        "headers" => {
                            if let Expression::ObjectExpression(hobj) = &p.value {
                                for hp in &hobj.properties {
                                    if let ObjectPropertyKind::ObjectProperty(hkv) = hp {
                                        if let Some(hk) = property_key_name(&hkv.key) {
                                            let hv = self.lower_expr(&hkv.value, None)?;
                                            parts.headers_pairs.push((str_lit(&hk), ensure_str(hv)));
                                        }
                                    }
                                }
                            } else {
                                let hv = self.lower_expr(&p.value, None)?;
                                parts.headers_raw = Some(IrExpr::new(IrType::String, hv.kind));
                            }
                        }
                        "body" => {
                            let bv = self.lower_expr(&p.value, None)?;
                            if bv.ty.is_solid_brand("HttpForm") {
                                parts.body_is_form = true;
                                parts.body = Some(IrExpr::new(IrType::String, bv.kind));
                            } else {
                                parts.body = Some(ensure_str(bv));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(parts)
    }

    fn build_headers_string(
        &mut self,
        pairs: Vec<(IrExpr, IrExpr)>,
        raw: Option<IrExpr>,
        add_form_ct_if_missing: bool,
    ) -> IrExpr {
        let mut has_ct = false;
        let mut acc = raw.unwrap_or_else(|| str_lit(""));
        for (k, v) in pairs {
            if let IrExprKind::String(ref ks) = k.kind {
                if ks.eq_ignore_ascii_case("content-type") {
                    has_ct = true;
                }
            }
            let line = IrExpr::new(
                IrType::String,
                IrExprKind::StringConcat(
                    Box::new(IrExpr::new(
                        IrType::String,
                        IrExprKind::StringConcat(
                            Box::new(IrExpr::new(
                                IrType::String,
                                IrExprKind::StringConcat(Box::new(k), Box::new(str_lit(": "))),
                            )),
                            Box::new(v),
                        ),
                    )),
                    Box::new(str_lit("\n")),
                ),
            );
            acc = if matches!(&acc.kind, IrExprKind::String(s) if s.is_empty()) {
                line
            } else {
                IrExpr::new(
                    IrType::String,
                    IrExprKind::StringConcat(Box::new(acc), Box::new(line)),
                )
            };
        }
        if add_form_ct_if_missing && !has_ct {
            let ct_line = str_lit("content-type: application/x-www-form-urlencoded; charset=utf-8\n");
            acc = if matches!(&acc.kind, IrExprKind::String(s) if s.is_empty()) {
                ct_line
            } else {
                IrExpr::new(
                    IrType::String,
                    IrExprKind::StringConcat(Box::new(acc), Box::new(ct_line)),
                )
            };
        }
        acc
    }

    /// Lowers property access (`obj.prop`) on built-in HTTP / Fetch / Streaming / JSON / WS brands.
    pub(super) fn try_lower_net_field_access(
        &mut self,
        obj: &IrExpr,
        prop: &str,
    ) -> Option<IrExpr> {
        let brand = obj.ty.solid_brand_name()?;
        match (brand, prop) {
            // ---- HttpRequest / Request ----
            ("HttpRequest", "method") => Some(IrExpr::new(IrType::String, IrExprKind::HttpMethod)),
            ("HttpRequest", "path") => Some(IrExpr::new(IrType::String, IrExprKind::HttpPath)),
            ("HttpRequest", "url") => {
                Some(IrExpr::new(IrType::String, IrExprKind::HttpPathWithQuery))
            }
            ("HttpRequest", "queryString") => {
                Some(IrExpr::new(IrType::String, IrExprKind::HttpQueryRaw))
            }
            ("HttpRequest", "query") => Some(IrExpr::new(
                IrType::solid_brand("HttpQuery"),
                IrExprKind::Int32(1),
            )),
            ("HttpRequest", "headers") => Some(IrExpr::new(
                IrType::solid_brand("HttpReqHeaders"),
                IrExprKind::Int32(1),
            )),
            ("HttpRequest", "body") => Some(IrExpr::new(
                IrType::solid_brand("HttpReqStream"),
                IrExprKind::Int32(1),
            )),
            ("HttpRequest", "wsConnectionId") => Some(IrExpr::new(
                IrType::String,
                IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-connection-id"))),
            )),
            ("HttpRequest", "wsEvent") => Some(IrExpr::new(
                IrType::String,
                IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-event"))),
            )),
            ("HttpRequest", "wsOpcode") => Some(IrExpr::new(
                IrType::String,
                IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-opcode"))),
            )),
            ("HttpRequest", "wsPath") => Some(IrExpr::new(
                IrType::String,
                IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-path"))),
            )),

            // ---- HttpResponse / Response (Fetch & Server unified) ----
            ("HttpResponse", "headers") => Some(IrExpr::new(
                IrType::solid_brand("HttpRespHeaders"),
                IrExprKind::Int32(1),
            )),
            ("HttpResponse", "status") => Some(IrExpr::new(
                IrType::Number,
                IrExprKind::CastNumber {
                    expr: Box::new(IrExpr::new(IrType::Int32, obj.kind.clone())),
                    target: IrType::Number,
                },
            )),
            ("HttpResponse", "ok") => {
                let st_local = self.alloc_net_temp("__http_st", IrType::Int32);
                let set_st = IrExpr::new(
                    IrType::Int32,
                    IrExprKind::LocalSet(st_local, Box::new(IrExpr::new(IrType::Int32, obj.kind.clone()))),
                );
                let ge_200 = IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Binary {
                        op: BinaryOp::Ge,
                        left: Box::new(set_st),
                        right: Box::new(IrExpr::new(IrType::Int32, IrExprKind::Int32(200))),
                    },
                );
                let lt_300 = IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Binary {
                        op: BinaryOp::Lt,
                        left: Box::new(IrExpr::new(IrType::Int32, IrExprKind::LocalGet(st_local))),
                        right: Box::new(IrExpr::new(IrType::Int32, IrExprKind::Int32(300))),
                    },
                );
                Some(IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Logical {
                        op: LogicalOp::And,
                        left: Box::new(ge_200),
                        right: Box::new(lt_300),
                    },
                ))
            }
            ("HttpResponse", "statusText") => {
                let st_local = self.alloc_net_temp("__http_st", IrType::Int32);
                let txt_local = self.alloc_net_temp("__http_st_txt", IrType::String);
                let mut seq = Vec::with_capacity(17);
                seq.push(IrExpr::new(
                    IrType::Int32,
                    IrExprKind::LocalSet(
                        st_local,
                        Box::new(IrExpr::new(IrType::Int32, obj.kind.clone())),
                    ),
                ));
                seq.push(IrExpr::new(
                    IrType::String,
                    IrExprKind::LocalSet(txt_local, Box::new(str_lit(""))),
                ));
                for &(code, text) in &[
                    (200, "OK"),
                    (201, "Created"),
                    (204, "No Content"),
                    (301, "Moved Permanently"),
                    (302, "Found"),
                    (304, "Not Modified"),
                    (400, "Bad Request"),
                    (401, "Unauthorized"),
                    (403, "Forbidden"),
                    (404, "Not Found"),
                    (429, "Too Many Requests"),
                    (500, "Internal Server Error"),
                    (502, "Bad Gateway"),
                    (503, "Service Unavailable"),
                ] {
                    seq.push(IrExpr::new(
                        IrType::String,
                        IrExprKind::LocalSet(
                            txt_local,
                            Box::new(IrExpr::new(
                                IrType::String,
                                IrExprKind::Conditional {
                                    cond: Box::new(IrExpr::new(
                                        IrType::Boolean,
                                        IrExprKind::Binary {
                                            op: BinaryOp::Eq,
                                            left: Box::new(IrExpr::new(
                                                IrType::Int32,
                                                IrExprKind::LocalGet(st_local),
                                            )),
                                            right: Box::new(IrExpr::new(
                                                IrType::Int32,
                                                IrExprKind::Int32(code),
                                            )),
                                        },
                                    )),
                                    then_expr: Box::new(str_lit(text)),
                                    else_expr: Box::new(IrExpr::new(
                                        IrType::String,
                                        IrExprKind::LocalGet(txt_local),
                                    )),
                                },
                            )),
                        ),
                    ));
                }
                seq.push(IrExpr::new(IrType::String, IrExprKind::LocalGet(txt_local)));
                Some(IrExpr::new(IrType::String, IrExprKind::Sequence(seq)))
            }
            ("HttpResponse", "body") => Some(IrExpr::new(
                IrType::solid_brand("FetchStream"),
                IrExprKind::Int32(1),
            )),
            ("HttpResponse", "bodyUsed") => {
                Some(IrExpr::new(IrType::Boolean, IrExprKind::Bool(false)))
            }

            // ---- JsonValue ----
            ("JsonValue", "length") => Some(IrExpr::new(
                IrType::Number,
                IrExprKind::CastNumber {
                    expr: Box::new(IrExpr::new(
                        IrType::Int32,
                        IrExprKind::JsonLen {
                            json: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                            path: Box::new(str_lit("")),
                        },
                    )),
                    target: IrType::Number,
                },
            )),

            // ---- WebSocket ----
            ("WebSocket", "isOpen") => Some(IrExpr::new(
                IrType::Boolean,
                IrExprKind::Binary {
                    op: BinaryOp::Neq,
                    left: Box::new(IrExpr::new(IrType::Int32, obj.kind.clone())),
                    right: Box::new(IrExpr::new(IrType::Int32, IrExprKind::Int32(0))),
                },
            )),
            ("WebSocket", "readyState") => Some(IrExpr::new(
                IrType::Number,
                IrExprKind::Conditional {
                    cond: Box::new(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::Binary {
                            op: BinaryOp::Neq,
                            left: Box::new(IrExpr::new(IrType::Int32, obj.kind.clone())),
                            right: Box::new(IrExpr::new(IrType::Int32, IrExprKind::Int32(0))),
                        },
                    )),
                    then_expr: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(1.0))),
                    else_expr: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(3.0))),
                },
            )),
            ("WebSocket", "lastOk") => {
                self.wasi_usage.ws_client = true;
                Some(IrExpr::new(IrType::Boolean, IrExprKind::WsRecvOk))
            }
            _ => None,
        }
    }

    fn build_reader_read_result(&mut self, read_expr: IrExpr) -> IrExpr {
        let chunk_local = self.alloc_net_temp("__chunk", IrType::String);
        let obj_ty = ObjectType::from_fields([
            ObjectField {
                name: "done".into(),
                ty: IrType::Boolean,
                optional: false,
                readonly: false,
            },
            ObjectField {
                name: "value".into(),
                ty: IrType::String,
                optional: false,
                readonly: false,
            },
        ]);
        let layout = obj_ty.layout();
        let done_off = layout.field("done").unwrap().offset;
        let val_off = layout.field("value").unwrap().offset;

        let set_chunk = IrExpr::new(
            IrType::String,
            IrExprKind::LocalSet(chunk_local, Box::new(read_expr)),
        );
        let is_done = IrExpr::new(
            IrType::Boolean,
            IrExprKind::Binary {
                op: BinaryOp::Eq,
                left: Box::new(IrExpr::new(
                    IrType::Number,
                    IrExprKind::StringLen(Box::new(IrExpr::new(
                        IrType::String,
                        IrExprKind::LocalGet(chunk_local),
                    ))),
                )),
                right: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(0.0))),
            },
        );
        let val_get = IrExpr::new(IrType::String, IrExprKind::LocalGet(chunk_local));
        let obj_lit = IrExpr::new(
            IrType::Object(obj_ty),
            IrExprKind::ObjectLit {
                layout,
                fields: vec![
                    (done_off, IrType::Boolean, is_done),
                    (val_off, IrType::String, val_get),
                ],
            },
        );
        IrExpr::new(
            obj_lit.ty.clone(),
            IrExprKind::Sequence(vec![set_chunk, obj_lit]),
        )
    }

    /// Lowers instance method calls on HTTP / Fetch / Streaming / JSON / Form / WebSocket objects.
    pub(super) fn try_lower_net_method_call(
        &mut self,
        obj: &IrExpr,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> CompilerResult<Option<IrExpr>> {
        let Some(brand) = obj.ty.solid_brand_name() else {
            return Ok(None);
        };
        let needs_obj_side_effect = !matches!(
            obj.kind,
            IrExprKind::LocalGet(_) | IrExprKind::Int32(_) | IrExprKind::GlobalGet(_)
        );
        let chain_obj = |expr: IrExpr| -> IrExpr {
            if needs_obj_side_effect {
                let ty = expr.ty.clone();
                IrExpr::new(ty, IrExprKind::Sequence(vec![obj.clone(), expr]))
            } else {
                expr
            }
        };
        let res = match (brand, method) {
            // ---- HttpRequest / Request ----
            ("HttpRequest", "header") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(IrType::String, IrExprKind::HttpReqHeader(Box::new(k)))
            }
            ("HttpRequest", "queryParam") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(IrType::String, IrExprKind::HttpQueryGet(Box::new(k)))
            }
            ("HttpRequest", "text") | ("HttpRequest", "body") => {
                IrExpr::new(IrType::String, IrExprKind::HttpReqBody)
            }
            ("HttpRequest", "readChunk") => {
                let max = if !call.arguments.is_empty() {
                    self.lower_arg(call, 0, Some(&IrType::Number))?
                } else {
                    IrExpr::new(IrType::Int32, IrExprKind::Int32(16384))
                };
                IrExpr::new(IrType::String, IrExprKind::HttpReqBodyRead(Box::new(max)))
            }
            ("HttpRequest", "json") => IrExpr::new(
                IrType::solid_brand("JsonValue"),
                IrExprKind::HttpReqBody,
            ),
            ("HttpRequest", "jsonGet") => {
                let p = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::String,
                    IrExprKind::JsonGet {
                        json: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpReqBody)),
                        path: Box::new(p),
                    },
                )
            }
            ("HttpRequest", "form") | ("HttpRequest", "formData") => IrExpr::new(
                IrType::solid_brand("HttpForm"),
                IrExprKind::HttpReqBody,
            ),
            ("HttpRequest", "formParam") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::String,
                    IrExprKind::FormGet {
                        form: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpReqBody)),
                        key: Box::new(k),
                    },
                )
            }

            // ---- ReadableStream / Reader (Inbound & Outbound Fetch) ----
            ("HttpReqStream", "getReader") => IrExpr::new(
                IrType::solid_brand("HttpReqReader"),
                IrExprKind::Int32(1),
            ),
            ("HttpReqStream", "cancel")
            | ("HttpReqReader", "releaseLock")
            | ("HttpReqReader", "cancel") => IrExpr::new(IrType::Void, IrExprKind::Undefined),
            ("HttpReqReader", "read") => {
                let max = if !call.arguments.is_empty() {
                    self.lower_arg(call, 0, Some(&IrType::Number))?
                } else {
                    IrExpr::new(IrType::Int32, IrExprKind::Int32(16384))
                };
                let read = IrExpr::new(IrType::String, IrExprKind::HttpReqBodyRead(Box::new(max)));
                self.build_reader_read_result(read)
            }
            ("FetchStream", "getReader") => IrExpr::new(
                IrType::solid_brand("FetchReader"),
                IrExprKind::Int32(1),
            ),
            ("FetchStream", "cancel") | ("FetchReader", "cancel") => {
                self.wasi_usage.http_client = true;
                IrExpr::new(IrType::Void, IrExprKind::HttpFetchClose)
            }
            ("FetchReader", "releaseLock") => IrExpr::new(IrType::Void, IrExprKind::Undefined),
            ("FetchReader", "read") => {
                self.wasi_usage.http_client = true;
                let max = if !call.arguments.is_empty() {
                    self.lower_arg(call, 0, Some(&IrType::Number))?
                } else {
                    IrExpr::new(IrType::Int32, IrExprKind::Int32(16384))
                };
                let read = IrExpr::new(IrType::String, IrExprKind::HttpFetchRead(Box::new(max)));
                self.build_reader_read_result(read)
            }

            // ---- QueryParams (`req.query`) ----
            ("HttpQuery", "get") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(IrType::String, IrExprKind::HttpQueryGet(Box::new(k)))
            }
            ("HttpQuery", "has") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::FormHas {
                        form: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpQueryRaw)),
                        key: Box::new(k),
                    },
                )
            }
            ("HttpQuery", "toString") => {
                IrExpr::new(IrType::String, IrExprKind::HttpQueryRaw)
            }

            // ---- Inbound Request Headers (`req.headers`) ----
            ("HttpReqHeaders", "get") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(IrType::String, IrExprKind::HttpReqHeader(Box::new(k)))
            }
            ("HttpReqHeaders", "has") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Binary {
                        op: BinaryOp::Gt,
                        left: Box::new(IrExpr::new(
                            IrType::Number,
                            IrExprKind::StringLen(Box::new(IrExpr::new(
                                IrType::String,
                                IrExprKind::HttpReqHeader(Box::new(k)),
                            ))),
                        )),
                        right: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(0.0))),
                    },
                )
            }

            // ---- Response Headers (`res.headers` & `fetchResp.headers`) ----
            ("HttpRespHeaders", "set") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let v = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(k),
                        value: Box::new(v),
                        append: false,
                    },
                )
            }
            ("HttpRespHeaders", "append") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let v = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(k),
                        value: Box::new(v),
                        append: true,
                    },
                )
            }
            ("HttpRespHeaders", "get") => {
                self.wasi_usage.http_client = true;
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(IrType::String, IrExprKind::HttpFetchHeader(Box::new(k)))
            }
            ("HttpRespHeaders", "has") => {
                self.wasi_usage.http_client = true;
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Binary {
                        op: BinaryOp::Gt,
                        left: Box::new(IrExpr::new(
                            IrType::Number,
                            IrExprKind::StringLen(Box::new(IrExpr::new(
                                IrType::String,
                                IrExprKind::HttpFetchHeader(Box::new(k)),
                            ))),
                        )),
                        right: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(0.0))),
                    },
                )
            }

            // ---- Mutable `new Headers()` buffer ----
            ("HttpHeadersBuf", "append") | ("HttpHeadersBuf", "set") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let v = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                let line = IrExpr::new(
                    IrType::String,
                    IrExprKind::StringConcat(
                        Box::new(IrExpr::new(
                            IrType::String,
                            IrExprKind::StringConcat(
                                Box::new(IrExpr::new(
                                    IrType::String,
                                    IrExprKind::StringConcat(Box::new(k), Box::new(str_lit(": "))),
                                )),
                                Box::new(v),
                            ),
                        )),
                        Box::new(str_lit("\n")),
                    ),
                );
                let combined = IrExpr::new(
                    IrType::solid_brand("HttpHeadersBuf"),
                    IrExprKind::StringConcat(
                        Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        Box::new(line),
                    ),
                );
                if let IrExprKind::LocalGet(lidx) = obj.kind {
                    IrExpr::new(
                        IrType::solid_brand("HttpHeadersBuf"),
                        IrExprKind::LocalSet(lidx, Box::new(combined)),
                    )
                } else {
                    combined
                }
            }
            ("HttpHeadersBuf", "toString") => IrExpr::new(IrType::String, obj.kind.clone()),

            // ---- Unified `HttpResponse` / `Response` (Server streaming + Fetch client) ----
            ("HttpResponse", "status") => {
                let code = self.lower_arg(call, 0, Some(&IrType::Number))?;
                chain_obj(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::Sequence(vec![
                        IrExpr::new(IrType::Void, IrExprKind::HttpRespSetStatus(Box::new(code))),
                        IrExpr::new(IrType::solid_brand("HttpResponse"), IrExprKind::Int32(1)),
                    ]),
                ))
            }
            ("HttpResponse", "setHeader") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let v = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                chain_obj(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::Sequence(vec![
                        IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespSetHeader {
                                name: Box::new(k),
                                value: Box::new(v),
                                append: false,
                            },
                        ),
                        IrExpr::new(IrType::solid_brand("HttpResponse"), IrExprKind::Int32(1)),
                    ]),
                ))
            }
            ("HttpResponse", "appendHeader") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let v = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                chain_obj(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::Sequence(vec![
                        IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespSetHeader {
                                name: Box::new(k),
                                value: Box::new(v),
                                append: true,
                            },
                        ),
                        IrExpr::new(IrType::solid_brand("HttpResponse"), IrExprKind::Int32(1)),
                    ]),
                ))
            }
            ("HttpResponse", "write") | ("HttpResponse", "send") => {
                let chunk = ensure_str(self.lower_arg(call, 0, None)?);
                chain_obj(IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespWrite(Box::new(chunk)),
                ))
            }
            ("HttpResponse", "json") if call.arguments.is_empty() => {
                // Fetch client `await resp.json()`
                self.wasi_usage.http_client = true;
                chain_obj(IrExpr::new(
                    IrType::solid_brand("JsonValue"),
                    IrExprKind::HttpFetchReadAll,
                ))
            }
            ("HttpResponse", "json") => {
                // Server `res.json(data)`
                let val = self.lower_arg(call, 0, None)?;
                chain_obj(IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespWriteJson {
                        value: Box::new(val),
                        raw_if_json_str: false,
                    },
                ))
            }
            ("HttpResponse", "writeJson") => {
                let val = self.lower_arg(call, 0, None)?;
                chain_obj(IrExpr::new(
                    IrType::Void,
                    IrExprKind::Sequence(vec![
                        IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespWriteJson {
                                value: Box::new(val),
                                raw_if_json_str: false,
                            },
                        ),
                        IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespWrite(Box::new(str_lit("\n"))),
                        ),
                    ]),
                ))
            }
            ("HttpResponse", "form") | ("HttpResponse", "formData") if call.arguments.is_empty() => {
                // Fetch client `await resp.formData()` / `await resp.form()`
                self.wasi_usage.http_client = true;
                chain_obj(IrExpr::new(
                    IrType::solid_brand("HttpForm"),
                    IrExprKind::HttpFetchReadAll,
                ))
            }
            ("HttpResponse", "form") => {
                // Server `res.form(paramsOrObj)`
                let inner = if let Some(arg_expr) =
                    call.arguments.first().and_then(|a| a.as_expression())
                {
                    if let Expression::ObjectExpression(fobj) = arg_expr {
                        let mut writes = Vec::new();
                        for prop in &fobj.properties {
                            if let ObjectPropertyKind::ObjectProperty(p) = prop {
                                if let Some(k) = property_key_name(&p.key) {
                                    let v = ensure_str(self.lower_expr(&p.value, None)?);
                                    writes.push(IrExpr::new(
                                        IrType::Void,
                                        IrExprKind::HttpRespWriteFormField {
                                            key: Box::new(str_lit(&k)),
                                            value: Box::new(v),
                                        },
                                    ));
                                }
                            }
                        }
                        if writes.is_empty() {
                            IrExpr::new(
                                IrType::Void,
                                IrExprKind::HttpRespWriteForm(Box::new(str_lit(""))),
                            )
                        } else {
                            IrExpr::new(IrType::Void, IrExprKind::Sequence(writes))
                        }
                    } else {
                        let val = self.lower_expr(arg_expr, None)?;
                        let as_str = if val.ty.is_solid_brand("HttpForm") || val.ty.is_string_like()
                        {
                            IrExpr::new(IrType::String, val.kind)
                        } else {
                            ensure_str(val)
                        };
                        IrExpr::new(IrType::Void, IrExprKind::HttpRespWriteForm(Box::new(as_str)))
                    }
                } else {
                    IrExpr::new(
                        IrType::Void,
                        IrExprKind::HttpRespWriteForm(Box::new(str_lit(""))),
                    )
                };
                chain_obj(inner)
            }
            ("HttpResponse", "writeFormField") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let v = ensure_str(self.lower_arg(call, 1, None)?);
                chain_obj(IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespWriteFormField {
                        key: Box::new(k),
                        value: Box::new(v),
                    },
                ))
            }
            ("HttpResponse", "text") => {
                self.wasi_usage.http_client = true;
                chain_obj(IrExpr::new(IrType::String, IrExprKind::HttpFetchReadAll))
            }
            ("HttpResponse", "readChunk") => {
                self.wasi_usage.http_client = true;
                let max = if !call.arguments.is_empty() {
                    self.lower_arg(call, 0, Some(&IrType::Number))?
                } else {
                    IrExpr::new(IrType::Int32, IrExprKind::Int32(16384))
                };
                chain_obj(IrExpr::new(
                    IrType::String,
                    IrExprKind::HttpFetchRead(Box::new(max)),
                ))
            }
            ("HttpResponse", "close") => {
                self.wasi_usage.http_client = true;
                chain_obj(IrExpr::new(IrType::Void, IrExprKind::HttpFetchClose))
            }
            ("HttpResponse", "wsSetKey") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                chain_obj(IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(str_lit("x-solid-ws-key")),
                        value: Box::new(k),
                        append: false,
                    },
                ))
            }
            ("HttpResponse", "wsBroadcast") => {
                let mut steps = vec![IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(str_lit("x-solid-ws-broadcast")),
                        value: Box::new(str_lit("true")),
                        append: false,
                    },
                )];
                if !call.arguments.is_empty() {
                    let msg = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                    steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
                }
                chain_obj(IrExpr::new(IrType::Void, IrExprKind::Sequence(steps)))
            }
            ("HttpResponse", "wsSendTo") => {
                let id = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let mut steps = vec![IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(str_lit("x-solid-ws-target-conn")),
                        value: Box::new(id),
                        append: false,
                    },
                )];
                if call.arguments.len() >= 2 {
                    let msg = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                    steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
                }
                chain_obj(IrExpr::new(IrType::Void, IrExprKind::Sequence(steps)))
            }
            ("HttpResponse", "wsSendToKey") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let mut steps = vec![IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(str_lit("x-solid-ws-target-key")),
                        value: Box::new(k),
                        append: false,
                    },
                )];
                if call.arguments.len() >= 2 {
                    let msg = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                    steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
                }
                chain_obj(IrExpr::new(IrType::Void, IrExprKind::Sequence(steps)))
            }

            // ---- JsonValue ----
            ("JsonValue", "get") | ("JsonValue", "getString") => {
                let p = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::String,
                    IrExprKind::JsonGet {
                        json: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        path: Box::new(p),
                    },
                )
            }
            ("JsonValue", "getNumber") => {
                let p = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let raw = IrExpr::new(
                    IrType::String,
                    IrExprKind::JsonGet {
                        json: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        path: Box::new(p),
                    },
                );
                IrExpr::new(IrType::Number, IrExprKind::ParseFloat(Box::new(raw)))
            }
            ("JsonValue", "getBool") => {
                let p = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let raw = IrExpr::new(
                    IrType::String,
                    IrExprKind::JsonGet {
                        json: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        path: Box::new(p),
                    },
                );
                IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::StringEq(Box::new(raw), Box::new(str_lit("true"))),
                )
            }
            ("JsonValue", "has") => {
                let p = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::JsonHas {
                        json: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        path: Box::new(p),
                    },
                )
            }
            ("JsonValue", "len") => {
                let p = if !call.arguments.is_empty() {
                    ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?)
                } else {
                    str_lit("")
                };
                IrExpr::new(
                    IrType::Number,
                    IrExprKind::CastNumber {
                        expr: Box::new(IrExpr::new(
                            IrType::Int32,
                            IrExprKind::JsonLen {
                                json: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                                path: Box::new(p),
                            },
                        )),
                        target: IrType::Number,
                    },
                )
            }
            ("JsonValue", "at") => {
                let idx = ensure_str(self.lower_arg(call, 0, None)?);
                IrExpr::new(
                    IrType::solid_brand("JsonValue"),
                    IrExprKind::JsonGet {
                        json: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        path: Box::new(idx),
                    },
                )
            }
            ("JsonValue", "raw") | ("JsonValue", "toString") => {
                IrExpr::new(IrType::String, obj.kind.clone())
            }

            // ---- HttpForm (`URLSearchParams` / `FormData`) ----
            ("HttpForm", "get") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::String,
                    IrExprKind::FormGet {
                        form: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        key: Box::new(k),
                    },
                )
            }
            ("HttpForm", "has") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::FormHas {
                        form: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        key: Box::new(k),
                    },
                )
            }
            ("HttpForm", "append") | ("HttpForm", "set") => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let v = ensure_str(self.lower_arg(call, 1, None)?);
                let appended = IrExpr::new(
                    IrType::solid_brand("HttpForm"),
                    IrExprKind::FormAppend {
                        form: Box::new(IrExpr::new(IrType::String, obj.kind.clone())),
                        key: Box::new(k),
                        value: Box::new(v),
                    },
                );
                if let IrExprKind::LocalGet(lidx) = obj.kind {
                    IrExpr::new(
                        IrType::solid_brand("HttpForm"),
                        IrExprKind::LocalSet(lidx, Box::new(appended)),
                    )
                } else {
                    appended
                }
            }
            ("HttpForm", "toString") => IrExpr::new(IrType::String, obj.kind.clone()),

            // ---- Outbound WebSocket ----
            ("WebSocket", "send") => {
                self.wasi_usage.ws_client = true;
                let msg = ensure_str(self.lower_arg(call, 0, None)?);
                IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::WsSend {
                        handle: Box::new(IrExpr::new(IrType::Int32, obj.kind.clone())),
                        message: Box::new(msg),
                        is_binary: false,
                    },
                )
            }
            ("WebSocket", "sendBinary") => {
                self.wasi_usage.ws_client = true;
                let msg = ensure_str(self.lower_arg(call, 0, None)?);
                IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::WsSend {
                        handle: Box::new(IrExpr::new(IrType::Int32, obj.kind.clone())),
                        message: Box::new(msg),
                        is_binary: true,
                    },
                )
            }
            ("WebSocket", "recv") => {
                self.wasi_usage.ws_client = true;
                let timeout = if !call.arguments.is_empty() {
                    self.lower_arg(call, 0, Some(&IrType::Number))?
                } else {
                    IrExpr::new(IrType::Int32, IrExprKind::Int32(5000))
                };
                IrExpr::new(
                    IrType::String,
                    IrExprKind::WsRecv {
                        handle: Box::new(IrExpr::new(IrType::Int32, obj.kind.clone())),
                        timeout_ms: Box::new(timeout),
                    },
                )
            }
            ("WebSocket", "close") => {
                self.wasi_usage.ws_client = true;
                IrExpr::new(
                    IrType::Void,
                    IrExprKind::WsClose(Box::new(IrExpr::new(IrType::Int32, obj.kind.clone()))),
                )
            }
            _ => return Ok(None),
        };
        Ok(Some(res))
    }

    /// Lowers global function calls (`fetch`, `encodeURIComponent`, `decodeURIComponent`,
    /// `wsBroadcast`, `wsSetKey`, `wsSendTo`, `wsSendToKey`, `wsConnectionId`, `jsonGet`, etc.).
    pub(super) fn try_lower_net_global_call(
        &mut self,
        name: &str,
        call: &'a CallExpression<'a>,
    ) -> CompilerResult<Option<IrExpr>> {
        match name {
            "fetch" => {
                self.wasi_usage.http_client = true;
                let input_ast = call
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .ok_or_else(|| self.err_type(call.span.start, "fetch() requires a URL or Request argument"))?;
                let input = self.lower_expr(input_ast, None)?;
                let mut init = if let Some(init_ast) =
                    call.arguments.get(1).and_then(|a| a.as_expression())
                {
                    self.extract_fetch_init(init_ast)?
                } else {
                    FetchInitParts {
                        method: None,
                        status: None,
                        headers_pairs: Vec::new(),
                        headers_raw: None,
                        body: None,
                        body_is_form: false,
                    }
                };

                let (url, method, headers, body) = if input.ty.is_solid_brand("OutgoingRequest") {
                    let req_local = self.alloc_net_temp("__req", input.ty.clone());
                    let IrType::Object(ref o) = input.ty else {
                        unreachable!()
                    };
                    let layout = o.layout();
                    let set_req = IrExpr::new(
                        input.ty.clone(),
                        IrExprKind::LocalSet(req_local, Box::new(input.clone())),
                    );
                    let get_f = |fname: &str| {
                        let off = layout.field(fname).unwrap().offset;
                        IrExpr::new(
                            IrType::String,
                            IrExprKind::FieldGet {
                                object: Box::new(IrExpr::new(
                                    input.ty.clone(),
                                    IrExprKind::LocalGet(req_local),
                                )),
                                offset: off,
                            },
                        )
                    };
                    let url_e = IrExpr::new(
                        IrType::String,
                        IrExprKind::Sequence(vec![set_req, get_f("url")]),
                    );
                    let method_e = init.method.take().unwrap_or_else(|| get_f("method"));
                    let hdrs_e = if !init.headers_pairs.is_empty() || init.headers_raw.is_some() {
                        self.build_headers_string(
                            std::mem::take(&mut init.headers_pairs),
                            init.headers_raw.take(),
                            init.body_is_form,
                        )
                    } else {
                        get_f("headers")
                    };
                    let body_e = init.body.take().unwrap_or_else(|| get_f("body"));
                    (url_e, method_e, hdrs_e, body_e)
                } else {
                    let url_e = ensure_str(input);
                    let method_e = init.method.take().unwrap_or_else(|| str_lit("GET"));
                    let hdrs_e = self.build_headers_string(
                        std::mem::take(&mut init.headers_pairs),
                        init.headers_raw.take(),
                        init.body_is_form,
                    );
                    let body_e = init.body.take().unwrap_or_else(|| str_lit(""));
                    (url_e, method_e, hdrs_e, body_e)
                };

                Ok(Some(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::HttpFetchOpen {
                        method: Box::new(method),
                        url: Box::new(url),
                        headers: Box::new(headers),
                        body: Box::new(body),
                    },
                )))
            }
            "encodeURIComponent" => {
                let s = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                Ok(Some(IrExpr::new(
                    IrType::String,
                    IrExprKind::UrlEncode(Box::new(s)),
                )))
            }
            "decodeURIComponent" => {
                let s = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                Ok(Some(IrExpr::new(
                    IrType::String,
                    IrExprKind::UrlDecode(Box::new(s)),
                )))
            }
            "wsConnectionId" | "ws_connection_id" => Ok(Some(IrExpr::new(
                IrType::String,
                IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-connection-id"))),
            ))),
            "wsBroadcast" | "ws_broadcast" => {
                let mut steps = vec![IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(str_lit("x-solid-ws-broadcast")),
                        value: Box::new(str_lit("true")),
                        append: false,
                    },
                )];
                if !call.arguments.is_empty() {
                    let msg = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                    steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
                }
                Ok(Some(IrExpr::new(IrType::Void, IrExprKind::Sequence(steps))))
            }
            "wsSetKey" | "ws_set_key" => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                Ok(Some(IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(str_lit("x-solid-ws-key")),
                        value: Box::new(k),
                        append: false,
                    },
                )))
            }
            "wsSendTo" | "ws_send_to" => {
                let id = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let mut steps = vec![IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(str_lit("x-solid-ws-target-conn")),
                        value: Box::new(id),
                        append: false,
                    },
                )];
                if call.arguments.len() >= 2 {
                    let msg = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                    steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
                }
                Ok(Some(IrExpr::new(IrType::Void, IrExprKind::Sequence(steps))))
            }
            "wsSendToKey" | "ws_send_to_key" => {
                let k = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let mut steps = vec![IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespSetHeader {
                        name: Box::new(str_lit("x-solid-ws-target-key")),
                        value: Box::new(k),
                        append: false,
                    },
                )];
                if call.arguments.len() >= 2 {
                    let msg = ensure_str(self.lower_arg(call, 1, Some(&IrType::String))?);
                    steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
                }
                Ok(Some(IrExpr::new(IrType::Void, IrExprKind::Sequence(steps))))
            }
            _ => Ok(None),
        }
    }

    /// Lowers static calls `JSON.parse(...)`, `Response.json(...)`, `Response.redirect(...)`.
    pub(super) fn try_lower_net_static_call(
        &mut self,
        obj_name: &str,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> CompilerResult<Option<IrExpr>> {
        match (obj_name, method) {
            ("JSON", "parse") => {
                let s = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                Ok(Some(IrExpr::new(IrType::solid_brand("JsonValue"), s.kind)))
            }
            ("Response", "json") => {
                let data = self.lower_arg(call, 0, None)?;
                let mut seq = Vec::new();
                if let Some(init_ast) = call.arguments.get(1).and_then(|a| a.as_expression()) {
                    let init = self.extract_fetch_init(init_ast)?;
                    if let Some(st) = init.status {
                        seq.push(IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespSetStatus(Box::new(st)),
                        ));
                    }
                    for (k, v) in init.headers_pairs {
                        seq.push(IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespSetHeader {
                                name: Box::new(k),
                                value: Box::new(v),
                                append: false,
                            },
                        ));
                    }
                }
                seq.push(IrExpr::new(
                    IrType::Void,
                    IrExprKind::HttpRespWriteJson {
                        value: Box::new(data),
                        raw_if_json_str: false,
                    },
                ));
                seq.push(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::Int32(1),
                ));
                Ok(Some(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::Sequence(seq),
                )))
            }
            ("Response", "redirect") => {
                let url = ensure_str(self.lower_arg(call, 0, Some(&IrType::String))?);
                let status = if call.arguments.len() >= 2 {
                    self.lower_arg(call, 1, Some(&IrType::Number))?
                } else {
                    IrExpr::new(IrType::Int32, IrExprKind::Int32(302))
                };
                Ok(Some(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::Sequence(vec![
                        IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespSetStatus(Box::new(status)),
                        ),
                        IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespSetHeader {
                                name: Box::new(str_lit("location")),
                                value: Box::new(url),
                                append: false,
                            },
                        ),
                        IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespWrite(Box::new(str_lit(""))),
                        ),
                        IrExpr::new(IrType::solid_brand("HttpResponse"), IrExprKind::Int32(1)),
                    ]),
                )))
            }
            _ => Ok(None),
        }
    }

    /// Lowers `new WebSocket(...)`, `new Headers(...)`, `new URLSearchParams(...)`,
    /// `new FormData(...)`, `new Response(...)`, `new Request(...)`.
    pub(super) fn try_lower_net_new(
        &mut self,
        name: &str,
        n: &'a NewExpression<'a>,
    ) -> CompilerResult<Option<IrExpr>> {
        match name {
            "WebSocket" => {
                self.wasi_usage.ws_client = true;
                let url_ast = n
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .ok_or_else(|| self.err_type(n.span.start, "new WebSocket() requires a URL"))?;
                let url = ensure_str(self.lower_expr(url_ast, Some(&IrType::String))?);
                let headers = if let Some(h_ast) = n.arguments.get(1).and_then(|a| a.as_expression())
                {
                    if let Expression::ObjectExpression(hobj) = h_ast {
                        let mut pairs = Vec::new();
                        for hp in &hobj.properties {
                            if let ObjectPropertyKind::ObjectProperty(hkv) = hp {
                                if let Some(hk) = property_key_name(&hkv.key) {
                                    let hv = ensure_str(self.lower_expr(&hkv.value, None)?);
                                    pairs.push((str_lit(&hk), hv));
                                }
                            }
                        }
                        self.build_headers_string(pairs, None, false)
                    } else {
                        let hv = self.lower_expr(h_ast, None)?;
                        IrExpr::new(IrType::String, hv.kind)
                    }
                } else {
                    str_lit("")
                };
                Ok(Some(IrExpr::new(
                    IrType::solid_brand("WebSocket"),
                    IrExprKind::WsConnect {
                        url: Box::new(url),
                        headers: Box::new(headers),
                    },
                )))
            }
            "Headers" => {
                let raw = if let Some(arg) = n.arguments.first().and_then(|a| a.as_expression()) {
                    if let Expression::ObjectExpression(hobj) = arg {
                        let mut pairs = Vec::new();
                        for hp in &hobj.properties {
                            if let ObjectPropertyKind::ObjectProperty(hkv) = hp {
                                if let Some(hk) = property_key_name(&hkv.key) {
                                    let hv = ensure_str(self.lower_expr(&hkv.value, None)?);
                                    pairs.push((str_lit(&hk), hv));
                                }
                            }
                        }
                        self.build_headers_string(pairs, None, false)
                    } else {
                        ensure_str(self.lower_expr(arg, None)?)
                    }
                } else {
                    str_lit("")
                };
                Ok(Some(IrExpr::new(
                    IrType::solid_brand("HttpHeadersBuf"),
                    raw.kind,
                )))
            }
            "URLSearchParams" | "FormData" => {
                let mut acc = str_lit("");
                if let Some(arg) = n.arguments.first().and_then(|a| a.as_expression()) {
                    if let Expression::ObjectExpression(fobj) = arg {
                        for prop in &fobj.properties {
                            if let ObjectPropertyKind::ObjectProperty(p) = prop {
                                if let Some(k) = property_key_name(&p.key) {
                                    let v = ensure_str(self.lower_expr(&p.value, None)?);
                                    acc = IrExpr::new(
                                        IrType::String,
                                        IrExprKind::FormAppend {
                                            form: Box::new(acc),
                                            key: Box::new(str_lit(&k)),
                                            value: Box::new(v),
                                        },
                                    );
                                }
                            }
                        }
                    } else {
                        acc = ensure_str(self.lower_expr(arg, None)?);
                    }
                }
                Ok(Some(IrExpr::new(IrType::solid_brand("HttpForm"), acc.kind)))
            }
            "Response" => {
                let mut seq = Vec::new();
                let mut body_is_form = false;
                let body_opt = if let Some(b_ast) =
                    n.arguments.first().and_then(|a| a.as_expression())
                {
                    let b = self.lower_expr(b_ast, None)?;
                    if matches!(b.ty, IrType::Null | IrType::Undefined) {
                        None
                    } else if b.ty.is_solid_brand("HttpForm") {
                        body_is_form = true;
                        Some(IrExpr::new(IrType::String, b.kind))
                    } else {
                        Some(ensure_str(b))
                    }
                } else {
                    None
                };
                if let Some(init_ast) = n.arguments.get(1).and_then(|a| a.as_expression()) {
                    let init = self.extract_fetch_init(init_ast)?;
                    if let Some(st) = init.status {
                        seq.push(IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespSetStatus(Box::new(st)),
                        ));
                    }
                    for (k, v) in init.headers_pairs {
                        seq.push(IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespSetHeader {
                                name: Box::new(k),
                                value: Box::new(v),
                                append: false,
                            },
                        ));
                    }
                }
                if let Some(body) = body_opt {
                    if body_is_form {
                        seq.push(IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespWriteForm(Box::new(body)),
                        ));
                    } else {
                        seq.push(IrExpr::new(
                            IrType::Void,
                            IrExprKind::HttpRespWrite(Box::new(body)),
                        ));
                    }
                } else {
                    seq.push(IrExpr::new(
                        IrType::Void,
                        IrExprKind::HttpRespWrite(Box::new(str_lit(""))),
                    ));
                }
                seq.push(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::Int32(1),
                ));
                Ok(Some(IrExpr::new(
                    IrType::solid_brand("HttpResponse"),
                    IrExprKind::Sequence(seq),
                )))
            }
            "Request" => {
                let url_ast = n
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .ok_or_else(|| self.err_type(n.span.start, "new Request() requires a URL"))?;
                let url = ensure_str(self.lower_expr(url_ast, Some(&IrType::String))?);
                let mut init = if let Some(init_ast) =
                    n.arguments.get(1).and_then(|a| a.as_expression())
                {
                    self.extract_fetch_init(init_ast)?
                } else {
                    FetchInitParts {
                        method: None,
                        status: None,
                        headers_pairs: Vec::new(),
                        headers_raw: None,
                        body: None,
                        body_is_form: false,
                    }
                };
                let method = init.method.take().unwrap_or_else(|| str_lit("GET"));
                let headers = self.build_headers_string(
                    std::mem::take(&mut init.headers_pairs),
                    init.headers_raw.take(),
                    init.body_is_form,
                );
                let body = init.body.take().unwrap_or_else(|| str_lit(""));
                let req_ty = outgoing_request_type();
                let IrType::Object(ref o) = req_ty else {
                    unreachable!()
                };
                let layout = o.layout();
                let fields = vec![
                    (
                        layout.field("__solid_brand").unwrap().offset,
                        IrType::Literal(LiteralType::String("OutgoingRequest".into())),
                        str_lit("OutgoingRequest"),
                    ),
                    (layout.field("body").unwrap().offset, IrType::String, body),
                    (
                        layout.field("headers").unwrap().offset,
                        IrType::String,
                        headers,
                    ),
                    (
                        layout.field("method").unwrap().offset,
                        IrType::String,
                        method,
                    ),
                    (layout.field("url").unwrap().offset, IrType::String, url),
                ];
                Ok(Some(IrExpr::new(
                    req_ty,
                    IrExprKind::ObjectLit { layout, fields },
                )))
            }
            _ => Ok(None),
        }
    }
}
