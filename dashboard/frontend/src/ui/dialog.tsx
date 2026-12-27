"use client";

// The shadcn/ui dialog for Base UI (https://ui.shadcn.com/docs/components/base/dialog, MIT).
// Its parts and names are the same. The looks are in page.css, because this page has no Tailwind.

import { Dialog as Primitive } from "@base-ui/react/dialog";
import type { ComponentProps } from "react";
import { Icon } from "./icon";

export const Dialog = (props: Primitive.Root.Props) => <Primitive.Root {...props} />;

type ContentProps = Omit<Primitive.Popup.Props, "className"> & { showCloseButton?: boolean };

export function DialogContent({ children, showCloseButton = true, ...props }: ContentProps) {
  return (
    <Primitive.Portal>
      <Primitive.Backdrop data-slot="dialog-overlay" className="dialog-overlay" />
      <Primitive.Popup data-slot="dialog-content" className="dialog-content" {...props}>
        {children}
        {showCloseButton && (
          <Primitive.Close data-slot="dialog-close" className="ib dialog-close" aria-label="Close" title="Close"><Icon name="close" /></Primitive.Close>
        )}
      </Primitive.Popup>
    </Primitive.Portal>
  );
}

export const DialogClose = (props: Primitive.Close.Props) => <Primitive.Close className="btn" {...props} />;

export const DialogHeader = (props: ComponentProps<"div">) => <div data-slot="dialog-header" className="dialog-header" {...props} />;

/** Scrolls when the dialog is taller than the window. The header and the buttons stay in view. */
export const DialogBody = (props: ComponentProps<"div">) => <div className="dialog-body" {...props} />;

export const DialogFooter = (props: ComponentProps<"div">) => <div data-slot="dialog-footer" className="dialog-footer" {...props} />;

export const DialogTitle = (props: Primitive.Title.Props) => <Primitive.Title data-slot="dialog-title" {...props} />;

export const DialogDescription = (props: Primitive.Description.Props) => (
  <Primitive.Description data-slot="dialog-description" className="mut" {...props} />
);
