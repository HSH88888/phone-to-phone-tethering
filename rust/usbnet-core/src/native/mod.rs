//! 안드로이드 접착제.
//!
//! 자바(`com.hsh.p2ptether`)가 USB 파이프와 TUN 을 `ParcelFileDescriptor` 로 열고 그 fd 만
//! 넘겨 주면, 여기서 [`engine::Engine`] 이 그 fd 로 바이트를 읽고 쓴다. JNI 로는
//! 정수(fd, 통계)만 오가므로 JNIEnv 함수 테이블을 직접 만질 일이 없다.
//!
//! 이 모듈은 안드로이드 전용 API 를 쓰지 않으므로(순수 `std` + `poll`) 호스트에서도
//! 그대로 컴파일되고 테스트된다.

pub mod engine;
pub mod fds;
pub mod jni;
