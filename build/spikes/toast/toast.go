//go:build windows

package main

import (
	"encoding/xml"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// group is the toast group; tag and group together name one notification.
const group = "spike"

type toastXML struct {
	XMLName  xml.Name `xml:"toast"`
	Launch   string   `xml:"launch,attr"`
	Duration string   `xml:"duration,attr,omitempty"`
	Binding  binding  `xml:"visual>binding"`
	// A pointer, so a toast without buttons has no actions element at all.
	Actions *actions `xml:"actions,omitempty"`
}

type actions struct {
	Action []action `xml:"action"`
}

type binding struct {
	Template string   `xml:"template,attr"`
	Text     []string `xml:"text"`
}

// action is a button. The product has none (ADR-0014 section 5); the spike adds
// one to learn how its argument arrives.
type action struct {
	Content   string `xml:"content,attr"`
	Arguments string `xml:"arguments,attr"`
}

// buildXML renders a toast. All text goes through encoding/xml, so it stays
// text.
func buildXML(launch string, text []string, buttons ...action) (string, error) {
	t := toastXML{
		Launch: launch, Duration: "long",
		Binding: binding{Template: "ToastGeneric", Text: text},
	}
	if len(buttons) > 0 {
		t.Actions = &actions{Action: buttons}
	}
	b, err := xml.Marshal(t)
	return string(b), err
}

// notifications wraps the WinRT objects one app identity needs.
type notifications struct {
	appID    hstring
	notifier *object // IToastNotifier
	factory  *object // IToastNotificationFactory
	history  *object // IToastNotificationHistory
	history2 *object // IToastNotificationHistory2
}

func open(appID string) (*notifications, error) {
	n := &notifications{}
	var err error
	if n.appID, err = newString(appID); err != nil {
		return nil, err
	}
	statics, err := factory("Windows.UI.Notifications.ToastNotificationManager", &iidManagerStatics)
	if err != nil {
		return nil, err
	}
	defer statics.release()
	// IToastNotificationManagerStatics.CreateToastNotifierWithId
	if err := statics.call(7, uintptr(n.appID), uintptr(unsafe.Pointer(&n.notifier))); err != nil { // #nosec G103 -- out parameter
		return nil, fmt.Errorf("CreateToastNotifierWithId: %w", err)
	}
	statics2, err := statics.query(&iidManagerStatics2)
	if err != nil {
		return nil, err
	}
	defer statics2.release()
	// IToastNotificationManagerStatics2.get_History
	if err := statics2.call(6, uintptr(unsafe.Pointer(&n.history))); err != nil { // #nosec G103 -- out parameter
		return nil, fmt.Errorf("get_History: %w", err)
	}
	if n.history2, err = n.history.query(&iidHistory2); err != nil {
		return nil, err
	}
	n.factory, err = factory("Windows.UI.Notifications.ToastNotification", &iidFactory)
	return n, err
}

// setting is IToastNotifier.get_Setting: whether Windows lets us notify.
func (n *notifications) setting() string {
	var v int32
	if err := n.notifier.call(8, uintptr(unsafe.Pointer(&v))); err != nil { // #nosec G103 -- out parameter
		return "unknown (" + err.Error() + ")"
	}
	names := []string{"enabled", "disabled for application", "disabled for user", "disabled by group policy", "disabled by manifest"}
	if v < 0 || int(v) >= len(names) {
		return fmt.Sprint(v)
	}
	return names[v]
}

// show makes a toast with the tag, subscribes to its three events and shows
// it. The returned object must stay referenced: releasing it drops the events.
func (n *notifications) show(tag, doc string, report func(string)) (*object, error) {
	content, err := loadXML(doc)
	if err != nil {
		return nil, err
	}
	defer content.release()
	var toast *object
	// IToastNotificationFactory.CreateToastNotification
	if err := n.factory.call(6, uintptr(unsafe.Pointer(content)), uintptr(unsafe.Pointer(&toast))); err != nil { // #nosec G103 -- COM in and out parameters
		return nil, fmt.Errorf("CreateToastNotification: %w", err)
	}
	toast2, err := toast.query(&iidToast2)
	if err != nil {
		return nil, err
	}
	defer toast2.release()
	for slot, value := range map[int]string{6: tag, 8: group} { // put_Tag, put_Group
		h, err := newString(value)
		if err != nil {
			return nil, err
		}
		err = toast2.call(slot, uintptr(h))
		h.free()
		if err != nil {
			return nil, fmt.Errorf("set tag or group: %w", err)
		}
	}
	// IToastNotification: add_Dismissed 9, add_Activated 11, add_Failed 13
	err = subscribe(toast, 11, iidActivatedHandler, func(args *object) {
		report(fmt.Sprintf("ACTIVATED tag=%s argument=%q", tag, activationArgument(args)))
	})
	if err != nil {
		return nil, fmt.Errorf("add_Activated: %w", err)
	}
	err = subscribe(toast, 9, iidDismissedHandler, func(args *object) {
		report(fmt.Sprintf("dismissed tag=%s reason=%s", tag, eventValue(args, iidDismissedArgs)))
	})
	if err != nil {
		return nil, fmt.Errorf("add_Dismissed: %w", err)
	}
	err = subscribe(toast, 13, iidFailedHandler, func(args *object) {
		report(fmt.Sprintf("FAILED tag=%s code=%s", tag, eventValue(args, iidFailedArgs)))
	})
	if err != nil {
		return nil, fmt.Errorf("add_Failed: %w", err)
	}
	if err := n.notifier.call(6, uintptr(unsafe.Pointer(toast))); err != nil { // #nosec G103 -- COM in parameter
		return nil, fmt.Errorf("showing the toast: %w", err)
	}
	return toast, nil
}

func loadXML(doc string) (*object, error) {
	inspectable, err := activate("Windows.Data.Xml.Dom.XmlDocument")
	if err != nil {
		return nil, err
	}
	defer inspectable.release()
	io, err := inspectable.query(&iidXMLDocumentIO)
	if err != nil {
		return nil, err
	}
	defer io.release()
	h, err := newString(doc)
	if err != nil {
		return nil, err
	}
	defer h.free()
	if err := io.call(6, uintptr(h)); err != nil { // LoadXml
		return nil, fmt.Errorf("LoadXml: %w", err)
	}
	return inspectable.query(&iidXMLDocument)
}

// activationArgument reads IToastActivatedEventArgs.get_Arguments.
func activationArgument(args *object) string {
	a, err := args.query(&iidActivatedArgs)
	if err != nil {
		return err.Error()
	}
	defer a.release()
	var h hstring
	if err := a.call(6, uintptr(unsafe.Pointer(&h))); err != nil { // #nosec G103 -- out parameter
		return err.Error()
	}
	defer h.free()
	return h.String()
}

// eventValue reads the one number of the dismissed (reason: 0 user, 1 app,
// 2 timed out) or failed (HRESULT) event arguments.
func eventValue(args *object, iid windows.GUID) string {
	a, err := args.query(&iid)
	if err != nil {
		return err.Error()
	}
	defer a.release()
	var v int32
	if err := a.call(6, uintptr(unsafe.Pointer(&v))); err != nil { // #nosec G103 -- out parameter
		return err.Error()
	}
	return fmt.Sprintf("%d (0x%08X)", v, uint32(v)) // #nosec G115 -- shown both ways
}

// count is how many of our toasts Windows keeps in Notification Center.
func (n *notifications) count() (uint32, error) {
	var view *object
	// IToastNotificationHistory2.GetHistoryWithId
	if err := n.history2.call(7, uintptr(n.appID), uintptr(unsafe.Pointer(&view))); err != nil { // #nosec G103 -- out parameter
		return 0, fmt.Errorf("GetHistory: %w", err)
	}
	defer view.release()
	var size uint32
	err := view.call(7, uintptr(unsafe.Pointer(&size))) // #nosec G103 -- out parameter, IVectorView.get_Size
	return size, err
}

func (n *notifications) remove(tag string) error {
	t, err := newString(tag)
	if err != nil {
		return err
	}
	defer t.free()
	g, err := newString(group)
	if err != nil {
		return err
	}
	defer g.free()
	// IToastNotificationHistory.RemoveGroupedTagWithId
	return n.history.call(8, uintptr(t), uintptr(g), uintptr(n.appID))
}

func (n *notifications) clear() error {
	return n.history.call(12, uintptr(n.appID)) // ClearWithId
}
