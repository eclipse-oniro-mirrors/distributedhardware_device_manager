/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import deviceManager from '@ohos.distributedHardware.deviceManager';
import { BusinessError } from '@ohos.base';
import UIExtensionContentSession from '@ohos.app.ability.UIExtensionContentSession';
import deviceInfo from '@ohos.deviceInfo';
import Constant from '../common/constant';
import i18n from '@ohos.i18n';
import { KeyCode } from '@ohos.multimodalInput.keyCode';
import uiMaterial from '@ohos.arkui.uiMaterial';

let dmClass: deviceManager.DeviceManager | null;
let TAG = '[DeviceManagerUI:PinDialog]==>';
let metaType: number = 11;
const ACTION_CANCEL_PINCODE_DISPLAY: number = 3;
const MSG_CANCEL_PIN_CODE_SHOW: number = 2;

@Component
struct PinCustomDialog {
  @State pinCode: string = '';
  @State pinCodeArr: Array<string> = [];
  @State btnColor: ResourceColor = Color.Transparent;
  @State isPC: boolean = false;
  @StorageProp('fontSizeScale') fontSizeScale: number = 1;
  @State contentHeight: number = 0;
  closeDialog: () => void = () => {};
  private scroller: Scroller = new Scroller();

  cancel() {
    console.log(TAG + 'destruction()');
    try {
      console.log(TAG + 'pin dialog terminateSelf');
      let session = AppStorage.get<UIExtensionContentSession>('pinSession');
      if (session) {
        session.terminateSelf();
      }
    } catch (err) {
      console.log(TAG + 'dialog cancel failed: ' + JSON.stringify(err));
    }
  }

  aboutToAppear() {
    console.log(TAG + 'aboutToAppear execute PinCustomDialog');
    if (AppStorage.get('metaType') != null) {
      metaType = AppStorage.get('metaType') as number;
    }
    this.isPC = Constant.isPC();
    // 获取pinCode
    this.pinCode = AppStorage.get('pinCode') as string;
    if (this.pinCode) {
        this.pinCodeArr = this.pinCode.split('');
    } else {
        console.error(TAG + 'pinCode is undefined or null');
        this.pinCodeArr = [];
    }
  }

  setUserOperation(operation: number, param: string) {
    console.log(TAG + 'setUserOperation: ' + operation);
    if (dmClass == null) {
      console.log(TAG + 'setUserOperation: ' + 'dmClass null');
      return;
    }
    try {
      dmClass.setUserOperation(operation, param);
    } catch (error) {
      console.log(TAG + 'dmClass setUserOperation failed');
    }
  }

  private getCappedFontSize(baseSize: number): string {
    let scale: number = (this.fontSizeScale > 0) ? this.fontSizeScale : 1;
    if (scale > 2) {
      scale = 2;
    }
    return (baseSize * scale) + 'vp';
  }

  private isTibetanLanguages(): boolean {
    console.info(`${TAG} isTibetanLanguages in`);
    let locale = new Intl.Locale(i18n.System.getSystemLanguage()).toString();
    console.info(`${TAG} isTibetanLanguages: ${locale}`);
    return Constant.TIBETAN_LANGUAGES.includes(locale);
  }

  build() {
    Column() {
    GridRow({
      columns: { xs: 4, sm: 8, md: this.isPC ? 24 : 12 },
      gutter: { x: 4 },
      breakpoints: { value: ['600vp', '840vp'], reference: BreakpointsReference.ComponentSize }
    }) {
      GridCol({ span: { xs: 4, sm: 8, md: this.isPC ? 24 : 12 }, offset: 0 }) {
        Scroll(this.scroller) {
          Column() {
            Flex({ direction: FlexDirection.Row, alignItems: ItemAlign.Center, justifyContent: FlexAlign.Center }) {
              Text($r('app.string.dm_connect_code'))
                .maxFontScale(2)
                .fontSize(this.getCappedFontSize(20))
                .fontColor($r('sys.color.ohos_id_color_text_primary'))
                .fontWeight(FontWeight.Bold)
                .textAlign(TextAlign.Center)
                .lineHeight(this.isTibetanLanguages() ? 32.5 : 0)
                .width('100%')
                .padding({
                  left: 24,
                  right: 24
                })
            }
            .width('100%')
            .constraintSize({ minHeight: 56 })
            .margin({ bottom: this.isPC ? 16 : 8 })

            Row() {
              Flex({ direction: FlexDirection.Row, alignItems: ItemAlign.Center, justifyContent: FlexAlign.Center }) {
                ForEach(this.pinCodeArr, (item: string) => {
                  Flex({ justifyContent: FlexAlign.Center, alignItems: ItemAlign.Center }) {
                    Text(item)
                      .maxFontScale(2)
                      .fontSize($r('sys.float.ohos_id_text_size_headline7'))
                      .fontColor($r('sys.color.ohos_id_color_text_primary'))
                      .fontWeight(FontWeight.Medium)
                  }.width('10%')
                  .height('100%')
                })
              }
              .width('100%')
              .height(48)
              .accessibilityText('[n1]' + this.pinCode + '[n0]')
            }
            .width('100%')
            .margin({ bottom: this.isPC ? 16 : 8 })

            Flex({ justifyContent: FlexAlign.Center }) {
              Button($r('app.string.dm_cancel'))
                .maxFontScale(2)
                .fontSize(this.getCappedFontSize(16))
                .fontColor($r('sys.color.ohos_id_color_text_primary_activated'))
                .constraintSize({ minHeight: 40 })
                .width('100%')
                .height(57)
                .backgroundColor(this.btnColor)
                .defaultFocus(true)
                .onKeyEvent((event?: KeyEvent) => {
                  if (event && event?.keyCode === KeyCode.KEYCODE_HOME && event?.type === KeyType.Down) {
                    console.log(TAG + 'onKeyEvent eventType: ' + event?.type)
                    return;
                  }
                  if (event && event?.keyCode === KeyCode.KEYCODE_HOME && event?.type === KeyType.Up) {
                    console.log(TAG + 'onKeyEvent eventType: ' + event?.type)
                    this.closeDialog();
                    this.cancel();
                    const param = {
                      'META_TYPE': metaType
                    };
                    const jsonStr = JSON.stringify(param);
                    this.setUserOperation(ACTION_CANCEL_PINCODE_DISPLAY, jsonStr);
                  }
                })
                .onClick(() => {
                  this.closeDialog();
                  this.cancel();
                  const param = {
                    'META_TYPE': metaType
                  };
                  const jsonStr = JSON.stringify(param);
                  this.setUserOperation(ACTION_CANCEL_PINCODE_DISPLAY, jsonStr);
                })
                .onHover((isHover?: boolean, event?: HoverEvent): void => {
                  if (isHover) {
                    this.btnColor = $r('sys.color.ohos_id_color_hover');
                  } else {
                    this.btnColor = this.isPC ? $r('sys.color.ohos_id_color_button_normal') : Color.Transparent;
                  }
                })
                .stateStyles({
                  pressed: {
                    .backgroundColor($r('sys.color.ohos_id_color_click_effect'))
                  },
                  normal: {
                    .backgroundColor(this.isPC ? $r('sys.color.ohos_id_color_button_normal') : Color.Transparent)
                  }
                })
            }
            .margin({
              left: 16,
              right: 16,
              bottom: this.isPC ? 24 : 16
            })
          }
          .width('100%')
          .onAreaChange((oldValue: Area, newValue: Area) => {
            this.contentHeight = newValue.height as number;
            console.info(TAG + 'contentHeight=' + this.contentHeight);
          })
        }
        .scrollable(ScrollDirection.Vertical)
        .scrollBar(BarState.Auto)
        .width('100%')
        .height(this.contentHeight > 0 ? this.contentHeight : 'auto')
        .constraintSize({ maxWidth: 400, maxHeight: `${300}` })
        .borderRadius($r('sys.float.ohos_id_corner_radius_dialog'))
      }
    }
    }
    .width('100%')
    .constraintSize({ maxWidth: 400 })
  }
}

@Entry
@Component
struct dialogPlusPage {
  private customDialogId: number = 0;

  @Builder
  buildPinDialog() {
    PinCustomDialog({ closeDialog: () => { this.closeDialog(); } });
  }

  private openPinDialog(): void {
    try {
      console.log(TAG + 'openCustomDialog start');
      this.getUIContext().getPromptAction().openCustomDialog({
        builder: () => {
          this.buildPinDialog();
        },
        onWillDismiss: (dismissDialogAction: DismissDialogAction) => {
          console.log(TAG + 'onWillDismiss reason: ' + dismissDialogAction.reason);
        },
        alignment: DialogAlignment.Center,
        offset: { dx: 0, dy: -20 },
        isModal: true,
        maskColor: $r('sys.color.ohos_id_color_mask_thin'),
        systemMaterial: new uiMaterial.ImmersiveMaterial({ style: uiMaterial.ImmersiveStyle.THICK })
      }).then((dialogId: number) => {
        console.log(TAG + 'openCustomDialog success id: ' + dialogId);
        this.customDialogId = dialogId;
      }).catch((err: Error) => {
        console.log(TAG + 'openCustomDialog failed: ' + JSON.stringify(err));
      });
    } catch (err) {
      console.log(TAG + 'openCustomDialog exception: ' + JSON.stringify(err));
    }
  }

  private closeDialog(): void {
    if (this.customDialogId) {
      try {
        this.getUIContext().getPromptAction().closeCustomDialog(this.customDialogId);
      } catch (err) {
        console.log(TAG + 'closeCustomDialog failed: ' + JSON.stringify(err));
      }
      this.customDialogId = 0;
    }
  }

  aboutToAppear() {
    this.initStatue();
    console.log(TAG + 'aboutToAppear execute')
    this.openPinDialog();
  }

  aboutToDisappear() {
    console.log(TAG + 'aboutToDisappear executed')
    this.closeDialog();
    if (dmClass != null) {
      try {
        dmClass.off('uiStateChange')
        try {
          dmClass.release();
        } catch (err) {
          let e: BusinessError = err as BusinessError;
          console.error(TAG + 'release device manager errCode:' + e.code + ',errMessage:' + e.message);
        }
      } catch (error) {
        console.log(TAG + 'dmClass release failed')
      }
      dmClass = null
    }
  }

  initStatue() {
    if (dmClass) {
      console.log(TAG + 'deviceManager exist');
      return;
    }
    deviceManager.createDeviceManager('com.ohos.devicemanagerui.pin',
      (err: Error, dm: deviceManager.DeviceManager) => {
        if (err) {
          console.log('createDeviceManager err:' + JSON.stringify(err) + ' --fail:' + JSON.stringify(dm))
          return
        }
        dmClass = dm
        dmClass.on('uiStateChange', (data: Record<string, string>) => {
          console.log('uiStateChange executed, dialog closed' + JSON.stringify(data))
          let tmpStr: Record<string, number> = JSON.parse(data.param)
          let msg: number = tmpStr.uiStateMsg as number
          if (msg === MSG_CANCEL_PIN_CODE_SHOW) {
            this.destruction()
          }
        })
      });
  }

  setUserOperation(operation: number, param: string) {
    console.log(TAG + 'setUserOperation: ' + operation)
    if (dmClass == null) {
      console.log(TAG + 'setUserOperation: ' + 'dmClass null')
      return;
    }
    try {
      dmClass.setUserOperation(operation, param);
    } catch (error) {
      console.log(TAG + 'dmClass setUserOperation failed')
    }
  }

  destruction() {
    console.log(TAG + 'destruction()');
    this.closeDialog();
    try {
      console.log(TAG + 'pin dialog terminateSelf');
      let session = AppStorage.get<UIExtensionContentSession>('pinSession');
      if (session) {
        session.terminateSelf();
      }
    } catch (err) {
      console.log(TAG + 'dialog cancel failed: ' + JSON.stringify(err));
    }
  }

  build() {
    Column() {
    }
  }
}